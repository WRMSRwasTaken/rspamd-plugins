--[[
Tests of lua_mmdb.lua: no Rspamd and no MaxMind files needed, the databases are
built in memory by a small writer below.

Runs with any Lua 5.1-5.5 or LuaJIT:
  luajit custom-asn/test/lua_mmdb_test.lua

Prints "ALL TESTS PASSED" at the end; a failing check raises an error.
]]

local script = debug.getinfo(1, 'S').source:gsub('^@', ''):gsub('\\', '/')
package.loaded.lua_mmdb = dofile((script:match('^(.*)/[^/]*$') or '.') .. '/../lua/lua_mmdb.lua')

-- The objects of Rspamd are userdata, as open files are
local function userdata(methods)
  local object = assert(io.open(script, 'r'))
  object:close()
  return debug.setmetatable(object, { __index = methods, __len = methods.len, __tostring = methods.str })
end

package.loaded.rspamd_text = { fromstring = function(s)
  return userdata({ str = function() return s end, len = function() return #s end })
end }
-- rspamd_ip: IPv4, and IPv6 with 8 groups or one ::
package.loaded.rspamd_ip = { from_string = function(s)
  local octets = {}
  if s:find(':', 1, true) then
    local _, colons = s:gsub(':', '')
    s = s:gsub('::', ':' .. ('0:'):rep(8 - colons))
    for group in s:gmatch('%x+') do
      local value = tonumber(group, 16)
      octets[#octets + 1] = math.floor(value / 256)
      octets[#octets + 1] = value % 256
    end
  else
    for octet in s:gmatch('%d+') do octets[#octets + 1] = tonumber(octet) end
  end
  return userdata({ to_table = function() return octets end })
end }

local function assert_equal(got, wanted)
  if got ~= wanted then
    error(string.format('got %s, expected %s', tostring(got), tostring(wanted)), 2)
  end
end
local function assert_nil(got) assert_equal(got, nil) end
local function assert_true(got) assert_equal(got, true) end
local function assert_false(got) assert_equal(got, false) end
local function assert_not_nil(got, err)
  if got == nil then error(err or 'got nil', 2) end
end
local function assert_type(got, wanted) assert_equal(type(got), wanted) end
local function assert_match(pattern, s)
  if not tostring(s):find(pattern) then error(tostring(s) .. ' does not match ' .. pattern, 2) end
end
local failures = 0
local function test(name, func)
  local ok, err = pcall(func)
  print((ok and 'ok: ' or 'FAIL: ') .. name .. (ok and '' or ': ' .. tostring(err)))
  failures = failures + (ok and 0 or 1)
end

do
  local lua_mmdb = require "lua_mmdb"
  local rspamd_ip = require "rspamd_ip"

  local floor = math.floor
  local char = string.char

  -- Big endian unsigned integer of the fixed width
  local function be(n, width)
    local out = {}
    for i = width, 1, -1 do
      out[i] = char(n % 256)
      n = floor(n / 256)
    end
    return table.concat(out)
  end

  -- Minimal big endian representation
  local function be_min(n)
    local out = ''
    while n > 0 do
      out = char(n % 256) .. out
      n = floor(n / 256)
    end
    return out
  end

  local function control(dtype, size)
    local ext = ''
    if dtype > 7 then
      ext = char(dtype - 7)
      dtype = 0
    end
    if size < 29 then
      return char(dtype * 32 + size) .. ext
    elseif size < 285 then
      return char(dtype * 32 + 29) .. ext .. be(size - 29, 1)
    elseif size < 65821 then
      return char(dtype * 32 + 30) .. ext .. be(size - 285, 2)
    end
    return char(dtype * 32 + 31) .. ext .. be(size - 65821, 3)
  end

  local enc = {}
  function enc.str(s)
    return control(2, #s) .. s
  end
  function enc.bytes(s)
    return control(4, #s) .. s
  end
  function enc.u16(n)
    local b = be_min(n)
    return control(5, #b) .. b
  end
  function enc.u32(n)
    local b = be_min(n)
    return control(6, #b) .. b
  end
  function enc.u64(n)
    local b = be_min(n)
    return control(9, #b) .. b
  end
  function enc.i32(n)
    if n < 0 then
      return control(8, 4) .. be(n + 4294967296, 4)
    end
    local b = be_min(n)
    return control(8, #b) .. b
  end
  function enc.bool(b)
    return control(14, b and 1 or 0)
  end
  -- Raw IEEE 754 representation is passed as is
  function enc.double(raw)
    return control(3, 8) .. raw
  end
  function enc.float(raw)
    return control(15, 4) .. raw
  end
  -- Ordered list: key1, value1, key2, value2, ... (values are already encoded)
  function enc.map(kv)
    local out = { control(7, #kv / 2) }
    for i = 1, #kv, 2 do
      out[#out + 1] = enc.str(kv[i])
      out[#out + 1] = kv[i + 1]
    end
    return table.concat(out)
  end
  function enc.array(items)
    return control(11, #items) .. table.concat(items)
  end
  function enc.pointer(offset)
    if offset < 2048 then
      return char(32 + floor(offset / 256)) .. be(offset % 256, 1)
    elseif offset < 526336 then
      offset = offset - 2048
      return char(32 + 8 + floor(offset / 65536)) .. be(offset % 65536, 2)
    elseif offset < 134744064 then
      offset = offset - 526336
      return char(32 + 16 + floor(offset / 16777216)) .. be(offset % 16777216, 3)
    end
    return char(32 + 24) .. be(offset, 4)
  end

  -- Builds a database
  -- params.networks is a list of { octets, prefix_len, data_offset }
  local function build(params)
    local nodes = { {} }

    for _, net in ipairs(params.networks) do
      local octets, prefix_len = net[1], net[2]
      local cur = 1
      for i = 0, prefix_len - 1 do
        local octet = octets[floor(i / 8) + 1]
        local side = floor(octet / 2 ^ (7 - i % 8)) % 2 + 1
        if i == prefix_len - 1 then
          nodes[cur][side] = { offset = net[3] }
        else
          local next_node = nodes[cur][side]
          if type(next_node) ~= 'number' then
            nodes[#nodes + 1] = {}
            next_node = #nodes
            nodes[cur][side] = next_node
          end
          cur = next_node
        end
      end
    end

    local node_count = #nodes
    local function record(child)
      if child == nil then
        return node_count
      elseif type(child) == 'number' then
        return child - 1
      end
      return node_count + 16 + child.offset
    end

    local tree = {}
    for i, node in ipairs(nodes) do
      local left, right = record(node[1]), record(node[2])
      if params.record_size == 24 then
        tree[i] = be(left, 3) .. be(right, 3)
      elseif params.record_size == 28 then
        tree[i] = be(left % 16777216, 3) ..
            char(floor(left / 16777216) * 16 + floor(right / 16777216)) ..
            be(right % 16777216, 3)
      else
        tree[i] = be(left, 4) .. be(right, 4)
      end
    end

    local metadata = enc.map({
      'binary_format_major_version', enc.u16(params.major_version or 2),
      'binary_format_minor_version', enc.u16(0),
      'build_epoch', enc.u64(1700000000),
      'database_type', enc.str('Test'),
      'description', enc.map({ 'en', enc.str('Test database') }),
      'ip_version', enc.u16(params.ip_version),
      'languages', enc.array({ enc.str('en') }),
      'node_count', enc.u32(node_count),
      'record_size', enc.u16(params.record_size),
    })

    return table.concat(tree) .. string.rep('\0', 16) .. params.data ..
        "\171\205\239MaxMind.com" .. metadata
  end

  -- Data section that is shared by the most of the tests
  local data_parts, data_len, offsets = {}, 0, {}
  local function add(name, encoded)
    offsets[name] = data_len
    data_parts[#data_parts + 1] = encoded
    data_len = data_len + #encoded
  end

  add('us', enc.map({
    'iso_code', enc.str('US'),
    'geoname_id', enc.u32(6252001),
    'names', enc.map({ 'de', enc.str('USA'), 'en', enc.str('United States') }),
  }))
  add('key', enc.str('registered_country'))
  add('google', enc.map({
    'autonomous_system_number', enc.u32(15169),
    'autonomous_system_organization', enc.str('GOOGLE'),
  }))
  add('geo', enc.map({
    'country', enc.pointer(offsets.us),
    'continent', enc.map({ 'code', enc.str('NA') }),
    'location', enc.map({
      'latitude', enc.double('\064\066\192\000\000\000\000\000'), -- 37.5
      'longitude', enc.double('\192\094\160\000\000\000\000\000'), -- -122.5
      'accuracy', enc.float('\063\192\000\000'), -- 1.5
      'offset', enc.i32(-28800),
      'small', enc.i32(42),
    }),
    'flags', enc.array({ enc.bool(true), enc.bool(false), enc.str('third') }),
    'is_anycast', enc.bool(true),
    'blob', enc.bytes('\000\001\002'),
    'big', enc.u64(4294967296 * 65536),
  }))
  -- A map with a key that is a pointer: cannot be created by enc.map
  add('ptr_key', control(7, 1) .. enc.pointer(offsets.key) .. enc.pointer(offsets.us))
  add('long', enc.map({
    's29', enc.str(string.rep('a', 100)),
    's30', enc.str(string.rep('b', 1000)),
    's31', enc.str(string.rep('c', 70000)),
    'after', enc.str('end'),
  }))
  -- A pointer that points to itself
  add('loop', enc.pointer(data_len))
  local data = table.concat(data_parts)

  local function v4_in_v6(o1, o2, o3, o4)
    return { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, o1, o2, o3, o4 }
  end
  local google_v6 = { 0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88 }

  local function build_v6(record_size)
    local networks = {
      { v4_in_v6(8, 8, 8, 0), 96 + 24, offsets.google },
      { v4_in_v6(8, 8, 4, 0), 96 + 22, offsets.geo },
      { v4_in_v6(10, 0, 0, 0), 96 + 8, offsets.ptr_key },
      { v4_in_v6(192, 0, 2, 1), 96 + 32, offsets.long },
      { v4_in_v6(198, 51, 100, 0), 96 + 24, offsets.loop },
      { google_v6, 32, offsets.google },
    }
    return build({ ip_version = 6, record_size = record_size, networks = networks, data = data })
  end

  for _, record_size in ipairs({ 24, 28, 32 }) do
    test("IPv6 database, record size " .. record_size, function()
      local db, err = lua_mmdb.load(build_v6(record_size))
      assert_not_nil(db, err)
      assert_equal(db.metadata.database_type, 'Test')
      assert_equal(db.metadata.record_size, record_size)
      assert_equal(db.metadata.build_epoch, 1700000000)
      assert_equal(db.metadata.languages[1], 'en')

      -- IPv4 lookups: the prefix is relative to the IPv4 address
      local offset, prefix_len = db:find({ 8, 8, 8, 8 })
      assert_equal(offset, offsets.google)
      assert_equal(prefix_len, 24)
      assert_equal(db:get(offset, { 'autonomous_system_number' }), 15169)
      assert_equal(db:get(offset, { 'autonomous_system_organization' }), 'GOOGLE')

      offset, prefix_len = db:find({ 8, 8, 7, 255 })
      assert_equal(offset, offsets.geo)
      assert_equal(prefix_len, 22)

      -- No data
      assert_nil(db:find({ 8, 8, 9, 1 }))
      assert_nil(db:find({ 192, 0, 2, 2 }))
      assert_nil(db:find({ 1, 2, 3, 4 }))

      -- A host route
      offset, prefix_len = db:find({ 192, 0, 2, 1 })
      assert_equal(offset, offsets.long)
      assert_equal(prefix_len, 32)

      -- IPv6 lookups, including IPv4 addresses in their IPv6 form
      offset, prefix_len = db:find(google_v6)
      assert_equal(offset, offsets.google)
      assert_equal(prefix_len, 32)
      offset, prefix_len = db:find(v4_in_v6(8, 8, 8, 8))
      assert_equal(offset, offsets.google)
      assert_equal(prefix_len, 120)
      assert_nil(db:find({ 0x20, 0x01, 0x48, 0x61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }))

      -- Garbage instead of an address
      assert_nil(db:find({ 1, 2, 3 }))
      assert_nil(db:find({}))
    end)
  end

  test("record values that need more than 24 bits", function()
    -- Place a record far away in the data section, so that both the high
    -- nibble of 28 bit records and the high octet of 32 bit ones are used
    local far_offset = #data + 17000000
    local far_data = data .. string.rep('\0', 17000000) .. enc.map({
      'autonomous_system_number', enc.u32(64496),
    })

    for _, record_size in ipairs({ 28, 32 }) do
      local db, err = lua_mmdb.load(build({
        ip_version = 4,
        record_size = record_size,
        data = far_data,
        networks = {
          -- Both sides of a node point to the far data
          { { 100, 64, 0, 0 }, 10, far_offset },
          { { 100, 0, 0, 0 }, 10, far_offset },
          { { 8, 8, 8, 0 }, 24, offsets.google },
        },
      }))
      assert_not_nil(db, err)

      local offset, prefix_len = db:find({ 100, 64, 1, 1 })
      assert_equal(offset, far_offset)
      assert_equal(prefix_len, 10)
      assert_equal(db:get(offset, { 'autonomous_system_number' }), 64496)
      offset = db:find({ 100, 1, 1, 1 })
      assert_equal(offset, far_offset)
      assert_equal(db:get(db:find({ 8, 8, 8, 8 }), { 'autonomous_system_number' }), 15169)
    end
  end)

  test("IPv4 database", function()
    local db, err = lua_mmdb.load(build({
      ip_version = 4,
      record_size = 24,
      data = data,
      networks = {
        { { 8, 8, 8, 0 }, 24, offsets.google },
        { { 128, 0, 0, 0 }, 1, offsets.geo },
      },
    }))
    assert_not_nil(db, err)

    local offset, prefix_len = db:find({ 8, 8, 8, 8 })
    assert_equal(offset, offsets.google)
    assert_equal(prefix_len, 24)
    offset, prefix_len = db:find({ 200, 1, 2, 3 })
    assert_equal(offset, offsets.geo)
    assert_equal(prefix_len, 1)
    -- IPv6 addresses cannot be found in an IPv4 database
    assert_nil(db:find(google_v6))
  end)

  test("IPv6 database with no IPv4 subtree", function()
    local db, err = lua_mmdb.load(build({
      ip_version = 6,
      record_size = 24,
      data = data,
      networks = {
        -- ::/8 as a whole, so there is a leaf before the 96th bit
        { v4_in_v6(0, 0, 0, 0), 8, offsets.geo },
        { google_v6, 32, offsets.google },
      },
    }))
    assert_not_nil(db, err)

    local offset, prefix_len = db:find({ 8, 8, 8, 8 })
    assert_equal(offset, offsets.geo)
    assert_equal(prefix_len, 0)
    assert_equal(db:find(google_v6), offsets.google)

    db = lua_mmdb.load(build({
      ip_version = 6,
      record_size = 24,
      data = data,
      networks = { { google_v6, 32, offsets.google } },
    }))
    assert_nil(db:find({ 8, 8, 8, 8 }))
    assert_equal(db:find(google_v6), offsets.google)
  end)

  test("data types and pointers", function()
    local db = lua_mmdb.load(build_v6(24))
    local res, prefix_len = db:lookup({ 8, 8, 4, 4 })
    assert_equal(prefix_len, 22)

    -- Pointer to a shared map
    assert_equal(res.country.iso_code, 'US')
    assert_equal(res.country.geoname_id, 6252001)
    assert_equal(res.country.names.en, 'United States')
    assert_equal(res.continent.code, 'NA')
    assert_equal(res.location.latitude, 37.5)
    assert_equal(res.location.longitude, -122.5)
    assert_equal(res.location.accuracy, 1.5)
    assert_equal(res.location.offset, -28800)
    assert_equal(res.location.small, 42)
    assert_equal(#res.flags, 3)
    assert_true(res.flags[1])
    assert_false(res.flags[2])
    assert_equal(res.flags[3], 'third')
    assert_true(res.is_anycast)
    assert_equal(res.blob, '\000\001\002')
    assert_equal(res.big, 2 ^ 48)

    -- A key of a map is a pointer as well as its value
    res = db:lookup({ 10, 1, 2, 3 })
    assert_equal(res.registered_country.iso_code, 'US')
  end)

  test("get decodes a single element", function()
    local db = lua_mmdb.load(build_v6(24))
    local offset = db:find({ 8, 8, 4, 4 })

    assert_equal(db:get(offset, { 'country', 'iso_code' }), 'US')
    assert_equal(db:get(offset, { 'country', 'names', 'de' }), 'USA')
    assert_equal(db:get(offset, { 'location', 'longitude' }), -122.5)
    assert_equal(db:get(offset, { 'is_anycast' }), true)
    -- Elements that follow the skipped maps, arrays and scalars
    assert_equal(db:get(offset, { 'blob' }), '\000\001\002')
    assert_equal(db:get(offset, { 'flags', 3 }), 'third')
    assert_equal(db:get(offset, { 'flags', 2 }), false)
    -- The whole subtree
    assert_equal(db:get(offset, { 'country' }).names.en, 'United States')
    assert_equal(db:get(offset, {}).continent.code, 'NA')

    -- Missing elements are not errors
    local res, err = db:get(offset, { 'country', 'no_such_key' })
    assert_nil(res)
    assert_nil(err)
    assert_nil(db:get(offset, { 'no_such_key', 'iso_code' }))
    assert_nil(db:get(offset, { 'flags', 4 }))
    assert_nil(db:get(offset, { 'flags', 0 }))
    assert_nil(db:get(offset, { 'flags', 'key' }))
    -- Scalars have no children
    assert_nil(db:get(offset, { 'is_anycast', 'key' }))

    offset = db:find({ 10, 1, 2, 3 })
    assert_equal(db:get(offset, { 'registered_country', 'iso_code' }), 'US')
  end)

  test("extended sizes", function()
    local db = lua_mmdb.load(build_v6(24))
    local offset = db:find({ 192, 0, 2, 1 })

    local res = db:decode(offset)
    assert_equal(res.s29, string.rep('a', 100))
    assert_equal(res.s30, string.rep('b', 1000))
    assert_equal(res.s31, string.rep('c', 70000))
    assert_equal(res.after, 'end')
    assert_equal(db:get(offset, { 'after' }), 'end')
    assert_equal(#db:get(offset, { 's31' }), 70000)
  end)

  test("broken data is reported and does not hang", function()
    local db = lua_mmdb.load(build_v6(24))

    local offset = db:find({ 198, 51, 100, 1 })
    assert_equal(offset, offsets.loop)
    local res, err = db:decode(offset)
    assert_nil(res)
    assert_type(err, 'string')
    res, err = db:get(offset, { 'key' })
    assert_nil(res)
    assert_type(err, 'string')
    res, err = db:lookup({ 198, 51, 100, 1 })
    assert_nil(res)
    assert_type(err, 'string')

    -- A string that is longer than the rest of a file, a map with missing elements
    db = lua_mmdb.load(build({
      ip_version = 4,
      record_size = 24,
      data = control(7, 2) .. enc.str('key') .. control(2, 5000) .. 'short',
      networks = { { { 203, 0, 113, 0 }, 24, 0 }, { { 203, 0, 114, 0 }, 24, 100000 } },
    }))
    res, err = db:decode(db:find({ 203, 0, 113, 1 }))
    assert_nil(res)
    assert_type(err, 'string')
    res, err = db:get(db:find({ 203, 0, 113, 1 }), { 'other' })
    assert_nil(res)
    assert_type(err, 'string')
    -- A record that points outside of a file
    res, err = db:decode(db:find({ 203, 0, 114, 1 }))
    assert_nil(res)
    assert_type(err, 'string')
  end)

  test("invalid databases are rejected", function()
    local res, err = lua_mmdb.load('')
    assert_nil(res)
    assert_type(err, 'string')
    res, err = lua_mmdb.load(string.rep('garbage', 1000))
    assert_nil(res)
    assert_type(err, 'string')
    res, err = lua_mmdb.load(nil)
    assert_nil(res)
    assert_type(err, 'string')
    -- Metadata that is not a map
    res, err = lua_mmdb.load("\171\205\239MaxMind.com" .. enc.str('metadata'))
    assert_nil(res)
    assert_type(err, 'string')
    -- Truncated metadata
    local good = build_v6(24)
    res, err = lua_mmdb.load(good:sub(1, #good - 10))
    assert_nil(res)
    assert_type(err, 'string')
    -- Search tree is cut off
    res, err = lua_mmdb.load(good:sub(#good - 300))
    assert_nil(res)
    assert_type(err, 'string')

    local networks = { { { 8, 8, 8, 0 }, 24, offsets.google } }
    res, err = lua_mmdb.load(build({ ip_version = 4, record_size = 24, data = data,
                                     networks = networks, major_version = 3 }))
    assert_nil(res)
    assert_match('version', err)
    res, err = lua_mmdb.load(build({ ip_version = 5, record_size = 24, data = data,
                                     networks = networks }))
    assert_nil(res)
    assert_match('IP version', err)
    res, err = lua_mmdb.load(build({ ip_version = 4, record_size = 20, data = data,
                                     networks = networks }))
    assert_nil(res)
    assert_match('record size', err)

    res, err = lua_mmdb.open('/nonexistent/database.mmdb')
    assert_nil(res)
    assert_not_nil(err)
  end)

  test("rspamd_ip and rspamd_text are accepted", function()
    local rspamd_text = require "rspamd_text"
    local db, err = lua_mmdb.load(rspamd_text.fromstring(build_v6(24)))
    assert_not_nil(db, err)

    local offset, prefix_len = db:find(rspamd_ip.from_string('8.8.8.8'))
    assert_equal(offset, offsets.google)
    assert_equal(prefix_len, 24)
    offset, prefix_len = db:find(rspamd_ip.from_string('2001:4860:4860::8888'))
    assert_equal(offset, offsets.google)
    assert_equal(prefix_len, 32)
    assert_nil(db:find(rspamd_ip.from_string('8.8.9.1')))

    local res
    res, prefix_len = db:lookup(rspamd_ip.from_string('8.8.5.1'))
    assert_equal(res.country.iso_code, 'US')
    assert_equal(prefix_len, 22)
  end)
end

if failures > 0 then
  error(string.format('%d test(s) failed', failures))
end
print('ALL TESTS PASSED')
