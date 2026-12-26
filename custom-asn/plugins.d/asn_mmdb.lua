--[[
ASN and country lookups in local MaxMind DB (mmdb) files instead of DNS.

Derived from the stock Rspamd asn plugin:
Copyright (c) 2016-2026, Vsevolod Stakhov <vsevolod@rspamd.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

A drop-in replacement for the stock asn plugin: it registers the same symbols
(ASN_CHECK, ASN, ASN_FAIL) and sets the same mempool variables (asn, ipnet,
country), so multimap, ratelimit, reputation, selectors, clickhouse and
elastic work as before. The stock asn module has to be disabled.

Requires lua_mmdb.lua in the Lua path, e.g. /etc/rspamd/lua/lua_mmdb.lua
]] --

local N = "asn_mmdb"

if confighelp then
  rspamd_config:add_example(nil, N,
    "Gets ASN and country of the sender's IP from local MaxMind DB files",
    [[
  asn_mmdb {
    # Paths to the databases, at least one is required. Files of MaxMind and
    # IPinfo Lite are supported; set both to the same path for IPinfo Lite
    asn = "/usr/share/GeoIP/GeoLite2-ASN.mmdb";
    country = "/usr/share/GeoIP/GeoLite2-Country.mmdb";
    # "registered_country" (where an address block is allocated) or "country"
    # (geolocation); IPinfo Lite has the geolocation only
    country_field = "registered_country";
    # Symbol to insert with the lookup results (false to disable)
    symbol = "ASN";
    # Check addresses from local networks as well
    check_local = false;
  }
  ]])
  return
end

local rspamd_logger = require "rspamd_logger"
local lua_util = require "lua_util"

local settings = {
  country_field = 'registered_country',
  symbol = 'ASN',
  check_local = false,
}

local lua_mmdb
local check_local = false
local symbol_fail = 'ASN_FAIL'

-- Databases are (re)loaded by the maps subsystem
local mmdb_dbs = {}
-- Fields to look for, the first one found is used
local mmdb_paths = {
  asn = {
    { 'autonomous_system_number' }, -- MaxMind: 174
    { 'asn' }, -- IPinfo: "AS174"
  },
  country = {}, -- Filled on configuration
}

-- `kinds` lists what the database is used for: "asn", "country" or both
local function mmdb_add_db(kinds, path)
  local kind = table.concat(kinds, ' and ')
  local map = rspamd_config:add_map({
    type = 'callback',
    url = path,
    description = string.format('MaxMind DB with %s information', kind),
    callback = function(data)
      local db, err = lua_mmdb.load(data)
      if db then
        for _, k in ipairs(kinds) do
          mmdb_dbs[k] = db
        end
        local built = db.metadata.build_epoch
        rspamd_logger.infox(rspamd_config, 'loaded %s database from %s: type %s, built %s',
          kind, path, db.metadata.database_type,
          built and os.date('!%Y-%m-%d %H:%M:%S UTC', built) or 'at an unknown time')
      else
        -- Keep the previous database, if any
        rspamd_logger.errx(rspamd_config, 'cannot load %s database from %s: %s',
          kind, path, err)
      end
    end,
  })

  if not map then
    rspamd_logger.errx(rspamd_config, 'cannot add map for %s database: %s', kind, path)
    return false
  end

  return true
end

-- Returns the first available value for the paths and the network prefix length
local function mmdb_query(task, kind, ip)
  local db = mmdb_dbs[kind]
  if not db then
    return nil
  end

  local offset, prefix_len = db:find(ip)
  if not offset then
    return nil
  end

  for _, path in ipairs(mmdb_paths[kind]) do
    local val, err = db:get(offset, path)
    if err then
      rspamd_logger.errx(task, 'cannot read %s database for ip %s: %s', kind, ip, err)
      return nil
    end
    if val ~= nil then
      return val, prefix_len
    end
  end

  return nil, prefix_len
end

local function asn_check(task)
  local ip = task:get_from_ip()
  if not (ip and ip:is_valid()) or
      (not check_local and ip:is_local()) then
    return
  end

  if not (mmdb_dbs.asn or mmdb_dbs.country) then
    task:insert_result(symbol_fail, 0, 'mmdb:no database is loaded')
    return
  end

  local asn, asn_prefix = mmdb_query(task, 'asn', ip)
  local country, country_prefix = mmdb_query(task, 'country', ip)

  -- Mempool variables are expected to be strings, as with the stock plugin:
  -- the number without "AS", and nothing instead of an empty value
  asn = asn and tostring(asn):match('%d+')
  if type(country) ~= 'string' or country == '' then
    country = nil
  end
  if not asn and not country then
    lua_util.debugm(N, task, 'no ASN information is available for the IP address %s', ip)
    return
  end

  -- A database has no explicit network: restore it from the depth of the search
  local ipnet
  local prefix_len = asn_prefix or country_prefix
  if prefix_len and prefix_len > 0 then
    local net = ip:apply_mask(prefix_len)
    if net then
      ipnet = string.format('%s/%s', net:to_string(), prefix_len)
    end
  end

  local descr_t = {}
  local mempool = task:get_mempool()
  if asn then
    mempool:set_variable("asn", asn)
    table.insert(descr_t, "asn:" .. asn)
  end
  if ipnet then
    mempool:set_variable("ipnet", ipnet)
    table.insert(descr_t, "ipnet:" .. ipnet)
  end
  if country then
    mempool:set_variable("country", country)
    table.insert(descr_t, "country:" .. country)
  end
  if settings.symbol then
    task:insert_result(settings.symbol, 0.0, descr_t)
  end
end

local function configure()
  local opts = rspamd_config:get_all_opt(N)
  if type(opts) ~= 'table' then
    return false
  end

  -- Both plugins register the same symbols, so only one of them can be active
  local stock_opts = rspamd_config:get_all_opt('asn')
  if type(stock_opts) == 'table' and stock_opts.enabled ~= false then
    rspamd_logger.errx(rspamd_config, 'the stock asn module is enabled as well: set `enabled = false` ' ..
      'in local.d/asn.conf to use %s; disabling %s', N, N)
    return false
  end

  local ok, mod = pcall(require, "lua_mmdb")
  if not ok then
    rspamd_logger.errx(rspamd_config, 'cannot load lua_mmdb library (is it installed as ' ..
      '%s/lua/lua_mmdb.lua?): %s', rspamd_paths and rspamd_paths.CONFDIR or '/etc/rspamd', mod)
    return false
  end
  lua_mmdb = mod

  for k, v in pairs(opts) do
    settings[k] = v
  end

  if not (settings.asn or settings.country) then
    rspamd_logger.errx(rspamd_config, 'no databases are defined: set path to `asn` and/or `country` database')
    return false
  end

  -- `registered_country` matches what the DNS provider returns (the country an
  -- address block is allocated to), `country` is the geographic location
  local country_field = settings.country_field
  if country_field ~= 'registered_country' and country_field ~= 'country' then
    rspamd_logger.errx(rspamd_config, 'invalid country_field: %s', country_field)
    return false
  end
  local country_fallback = country_field == 'country' and 'registered_country' or 'country'
  mmdb_paths.country = {
    { country_field, 'iso_code' },
    { country_fallback, 'iso_code' },
    { 'country_code' }, -- IPinfo; its `country` is the name of the country
  }

  local auth_and_local_conf = lua_util.config_check_local_or_authed(rspamd_config, N,
    false, true)
  check_local = auth_and_local_conf[1]

  if settings.symbol then
    symbol_fail = settings.symbol .. '_FAIL'
  end

  -- A database with both is loaded only once
  if settings.asn == settings.country then
    return mmdb_add_db({ 'asn', 'country' }, settings.asn)
  end
  for _, kind in ipairs({ 'asn', 'country' }) do
    if settings[kind] and not mmdb_add_db({ kind }, settings[kind]) then
      return false
    end
  end

  return true
end

if configure() then
  local id = rspamd_config:register_symbol({
    name = 'ASN_CHECK',
    type = 'prefilter',
    callback = asn_check,
    priority = lua_util.symbols_priorities.high,
    flags = 'empty,nostat',
  })
  if settings.symbol then
    rspamd_config:register_symbol({
      name = settings.symbol,
      parent = id,
      type = 'virtual',
      flags = 'empty,nostat',
      score = 0,
    })
  end
  rspamd_config:register_symbol {
    name = symbol_fail,
    parent = id,
    type = 'virtual',
    flags = 'empty,nostat',
    score = 0,
  }
else
  lua_util.disable_module(N, 'config')
end
