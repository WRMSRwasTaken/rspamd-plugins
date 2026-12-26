--[[
Tests of asn_mmdb.lua together with lua_mmdb.lua: stand-ins take the place of
Rspamd, and mmdb_writer.lua makes small databases in the form of MaxMind and
IPinfo Lite.

  luajit custom-asn/test/asn_mmdb_test.lua

Prints "ALL TESTS PASSED" at the end; a failing check raises an error.
]]

local script = debug.getinfo(1, 'S').source:gsub('^@', ''):gsub('\\', '/')
local test_dir = script:match('^(.*)/[^/]*$') or '.'
package.loaded.lua_mmdb = dofile(test_dir .. '/../lua/lua_mmdb.lua')
local writer = dofile(test_dir .. '/mmdb_writer.lua')
local enc = writer.enc

local errors, disabled, last_info
package.loaded.rspamd_logger = {
  infox = function(_, fmt, ...) last_info = string.format(fmt, ...) end,
  errx = function(_, fmt) errors[#errors + 1] = fmt end,
}
package.loaded.lua_util = {
  debugm = function() end,
  disable_module = function() disabled = true end,
  symbols_priorities = { high = 10 },
  config_check_local_or_authed = function(cfg, name)
    return { cfg:get_all_opt(name).check_local or false, true }
  end,
}

-- Networks: list of { octets, prefix length, record }
local function database(networks)
  local data, list = '', {}
  for i, net in ipairs(networks) do
    list[i] = { net[1], net[2], #data }
    data = data .. enc.map(net[3])
  end
  return writer.build({ ip_version = 4, record_size = 24, networks = list, data = data })
end

local function code(s) return enc.map({ 'iso_code', enc.str(s) }) end
local files = {
  ['asn.mmdb'] = database({
    { { 192, 0, 2, 0 }, 24, { 'autonomous_system_number', enc.u32(64496),
                              'autonomous_system_organization', enc.str('Example 7') } },
  }),
  ['country.mmdb'] = database({
    { { 192, 0, 0, 0 }, 16, { 'country', code('DE'), 'registered_country', code('US') } },
    { { 198, 51, 100, 0 }, 24, { 'country', code('FR') } },
  }),
  ['ipinfo.mmdb'] = database({
    { { 192, 0, 2, 128 }, 25, {
      'country', enc.str('Canada'), 'country_code', enc.str('CA'),
      'continent', enc.str('North America'), 'continent_code', enc.str('NA'),
      'asn', enc.str('AS64497'), 'as_name', enc.str('Example 7'), 'as_domain', enc.str('example.com') } },
    { { 198, 51, 100, 0 }, 24, { 'country', enc.str('France'), 'country_code', enc.str('FR'),
                                 'asn', enc.str('') } },
    { { 203, 0, 113, 0 }, 24, { 'country', enc.str(''), 'country_code', enc.str(''), 'asn', enc.str('') } },
    { { 10, 0, 0, 0 }, 8, { 'country_code', enc.str('ZZ'), 'asn', enc.str('AS64498') } },
  }),
}

-- Loads the plugin; returns its symbols, its maps and a function to check an address
local function load_plugin(opts, before_maps)
  local symbols, maps = {}, {}
  errors, disabled = {}, false
  _G.rspamd_config = {
    get_all_opt = function(_, name)
      if name == 'asn_mmdb' then return opts end
      return { enabled = false }
    end,
    add_map = function(_, map)
      maps[#maps + 1] = map
      return true
    end,
    register_symbol = function(_, symbol)
      symbols[symbol.name] = symbol
      return 1
    end,
  }
  dofile(test_dir .. '/../plugins.d/asn_mmdb.lua')
  if not before_maps then
    for _, map in ipairs(maps) do map.callback(files[map.url]) end
  end

  return symbols, maps, function(a, b, c, d)
    -- lua_mmdb takes a table of octets as an address
    local ip = { a, b, c, d,
      is_valid = function() return true end,
      is_local = function() return a == 10 end,
      apply_mask = function(_, len)
        local octets = { a, b, c, d }
        for i = 1, 4 do
          local unit = 2 ^ (8 - math.min(8, math.max(0, len - (i - 1) * 8)))
          octets[i] = string.format('%d', octets[i] - octets[i] % unit)
        end
        return { to_string = function() return table.concat(octets, '.') end }
      end,
    }
    local variables, results = {}, {}
    symbols.ASN_CHECK.callback({
      get_from_ip = function() return ip end,
      get_mempool = function()
        return { set_variable = function(_, name, value)
          assert(type(value) == 'string', name .. ' is not a string')
          variables[name] = value
        end }
      end,
      insert_result = function(_, symbol, _, options)
        results[symbol] = type(options) == 'table' and table.concat(options, ', ') or options
      end,
    })
    return results, variables
  end
end

local function equal(got, wanted)
  if got ~= wanted then
    error(string.format('got %s, expected %s', tostring(got), tostring(wanted)), 2)
  end
end
local failures = 0
local function test(name, func)
  local ok, err = pcall(func)
  print((ok and 'ok: ' or 'FAIL: ') .. name .. (ok and '' or ': ' .. tostring(err)))
  failures = failures + (ok and 0 or 1)
end

local maxmind = { asn = 'asn.mmdb', country = 'country.mmdb' }
local ipinfo = { asn = 'ipinfo.mmdb', country = 'ipinfo.mmdb' }

test('two MaxMind files', function()
  local _, maps, check = load_plugin(maxmind)
  equal(#maps, 2)
  local results, variables = check(192, 0, 2, 200)
  equal(results.ASN, 'asn:64496, ipnet:192.0.2.0/24, country:US')
  equal(variables.asn, '64496')
  equal(variables.ipnet, '192.0.2.0/24')
  equal(variables.country, 'US')
  -- Only `country` is there: it is used instead
  equal(check(198, 51, 100, 1).ASN, 'ipnet:198.51.100.0/24, country:FR')
  equal(check(203, 0, 113, 1).ASN, nil)
  equal(#errors, 0)
end)

test('country_field', function()
  local _, _, check = load_plugin({ asn = 'asn.mmdb', country = 'country.mmdb', country_field = 'country' })
  equal(check(192, 0, 2, 200).ASN, 'asn:64496, ipnet:192.0.2.0/24, country:DE')
  load_plugin({ country = 'country.mmdb', country_field = 'other' })
  equal(disabled, true)
end)

test('one MaxMind file', function()
  local _, maps, check = load_plugin({ asn = 'asn.mmdb' })
  equal(#maps, 1)
  equal(check(192, 0, 2, 200).ASN, 'asn:64496, ipnet:192.0.2.0/24')
  _, maps, check = load_plugin({ country = 'country.mmdb' })
  equal(#maps, 1)
  equal(check(192, 0, 2, 200).ASN, 'ipnet:192.0.0.0/16, country:US')
end)

test('IPinfo Lite, loaded once', function()
  for _, field in ipairs({ 'registered_country', 'country' }) do
    local _, maps, check = load_plugin({ asn = 'ipinfo.mmdb', country = 'ipinfo.mmdb', country_field = field })
    equal(#maps, 1)
    local results, variables = check(192, 0, 2, 200)
    equal(results.ASN, 'asn:64497, ipnet:192.0.2.128/25, country:CA')
    equal(variables.asn, '64497')
    equal(variables.ipnet, '192.0.2.128/25')
    equal(variables.country, 'CA')
    equal(#errors, 0)
  end
end)

test('IPinfo Lite with empty values', function()
  local _, _, check = load_plugin(ipinfo)
  local results, variables = check(198, 51, 100, 1)
  equal(results.ASN, 'ipnet:198.51.100.0/24, country:FR')
  equal(variables.asn, nil)
  results, variables = check(203, 0, 113, 1)
  equal(results.ASN, nil)
  equal(next(variables), nil)
end)

test('files of both providers', function()
  local _, maps, check = load_plugin({ asn = 'ipinfo.mmdb', country = 'country.mmdb' })
  equal(#maps, 2)
  equal(check(192, 0, 2, 200).ASN, 'asn:64497, ipnet:192.0.2.128/25, country:US')
end)

test('local addresses', function()
  local _, _, check = load_plugin(ipinfo)
  equal(next((check(10, 1, 2, 3))), nil)
  _, _, check = load_plugin({ asn = 'ipinfo.mmdb', country = 'ipinfo.mmdb', check_local = true })
  equal(check(10, 1, 2, 3).ASN, 'asn:64498, ipnet:10.0.0.0/8, country:ZZ')
end)

test('no database, and a broken file after a good one', function()
  local symbols, maps, check = load_plugin(ipinfo, true)
  equal(symbols.ASN_FAIL.type, 'virtual')
  equal(check(192, 0, 2, 200).ASN_FAIL, 'mmdb:no database is loaded')
  maps[1].callback(files['ipinfo.mmdb'])
  maps[1].callback(files['ipinfo.mmdb']:sub(1, 100))
  equal(#errors, 1)
  equal(check(192, 0, 2, 200).ASN, 'asn:64497, ipnet:192.0.2.128/25, country:CA')
end)

test('symbol', function()
  local symbols, _, check = load_plugin({ asn = 'asn.mmdb', symbol = 'NET' })
  equal(symbols.NET_FAIL.score, 0)
  equal(check(192, 0, 2, 200).NET, 'asn:64496, ipnet:192.0.2.0/24')
  symbols, _, check = load_plugin({ asn = 'asn.mmdb', symbol = false })
  equal(symbols.ASN, nil)
  local results, variables = check(192, 0, 2, 200)
  equal(next(results), nil)
  equal(variables.asn, '64496')
end)

test('build time in the log', function()
  load_plugin({ asn = 'asn.mmdb' })
  equal(last_info, 'loaded asn database from asn.mmdb: type Test, built 2023-11-14 22:13:20 UTC')
end)

test('no path', function()
  load_plugin({})
  equal(disabled, true)
end)

if failures > 0 then
  error(string.format('%d test(s) failed', failures))
end
print('ALL TESTS PASSED')
