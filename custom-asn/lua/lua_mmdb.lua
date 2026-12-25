--[[
Copyright (c) 2026, Vsevolod Stakhov <vsevolod@rspamd.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
]]--

--[[[
-- @module lua_mmdb
-- Pure Lua reader for the MaxMind DB (mmdb) file format, version 2.
--
-- The whole database is kept in memory as a Lua string, so a lookup is a walk
-- over at most 128 nodes of the search tree followed by decoding of the
-- requested fields: no I/O is performed after the database has been loaded.
--
-- The module uses plain arithmetic only, hence it works the same way with
-- LuaJIT and with Lua 5.3+.
--
-- @example
-- local lua_mmdb = require "lua_mmdb"
-- local db, err = lua_mmdb.open('/usr/share/GeoIP/GeoLite2-ASN.mmdb')
-- local offset, prefix_len = db:find(task:get_from_ip())
-- if offset then
--   local asn = db:get(offset, { 'autonomous_system_number' })
-- end
--]]

local exports = {}

local floor = math.floor
local str_byte = string.byte
local str_sub = string.sub
local str_find = string.find

local metadata_marker = "\171\205\239MaxMind.com"
-- The metadata is located at the end of a file and is limited in size
local metadata_max_size = 128 * 1024
-- The search tree and the data section are separated by 16 zero bytes
local data_separator_size = 16
-- Limit for the nesting of the data structures and for the chains of pointers
local max_depth = 32
local bit_masks = { 128, 64, 32, 16, 8, 4, 2, 1 }

-- Data types defined by the format
local T_POINTER = 1
local T_STRING = 2
local T_DOUBLE = 3
local T_BYTES = 4
local T_UINT16 = 5
local T_UINT32 = 6
local T_MAP = 7
local T_INT32 = 8
local T_UINT64 = 9
local T_UINT128 = 10
local T_ARRAY = 11
local T_BOOLEAN = 14
local T_FLOAT = 15

-- Readers of a single record (left or right) of a search tree node
local record_readers = {
  [24] = function(data, node, right)
    local pos = node * 6 + (right and 4 or 1)
    local b1, b2, b3 = str_byte(data, pos, pos + 2)
    return b1 * 65536 + b2 * 256 + b3
  end,
  [28] = function(data, node, right)
    local pos = node * 7 + 1
    if right then
      local b4, b5, b6, b7 = str_byte(data, pos + 3, pos + 6)
      return (b4 % 16) * 16777216 + b5 * 65536 + b6 * 256 + b7
    end
    local b1, b2, b3, b4 = str_byte(data, pos, pos + 3)
    return floor(b4 / 16) * 16777216 + b1 * 65536 + b2 * 256 + b3
  end,
  [32] = function(data, node, right)
    local pos = node * 8 + (right and 5 or 1)
    local b1, b2, b3, b4 = str_byte(data, pos, pos + 3)
    return b1 * 16777216 + b2 * 65536 + b3 * 256 + b4
  end,
}

-- Reads the control byte(s) of a data field
-- Returns the type, the size (raw 5 bits for pointers) and the next position
local function read_control(data, pos)
  local ctrl = str_byte(data, pos)
  if not ctrl then
    error('unexpected end of data')
  end
  pos = pos + 1

  local dtype = floor(ctrl / 32)
  local size = ctrl % 32

  if dtype == 0 then
    -- Extended type
    local ext = str_byte(data, pos)
    if not ext then
      error('unexpected end of data')
    end
    dtype = ext + 7
    pos = pos + 1
  end

  if dtype ~= T_POINTER and size >= 29 then
    local b1, b2, b3
    if size == 29 then
      b1 = str_byte(data, pos)
      if not b1 then
        error('unexpected end of data')
      end
      size = 29 + b1
      pos = pos + 1
    elseif size == 30 then
      b1, b2 = str_byte(data, pos, pos + 1)
      if not b2 then
        error('unexpected end of data')
      end
      size = 285 + b1 * 256 + b2
      pos = pos + 2
    else
      b1, b2, b3 = str_byte(data, pos, pos + 2)
      if not b3 then
        error('unexpected end of data')
      end
      size = 65821 + b1 * 65536 + b2 * 256 + b3
      pos = pos + 3
    end
  end

  return dtype, size, pos
end

-- Returns the offset a pointer refers to and the position after the pointer
local function read_pointer(data, pos, size)
  local psize = floor(size / 8)
  local value = size % 8

  if psize == 0 then
    local b1 = str_byte(data, pos)
    if not b1 then
      error('unexpected end of data')
    end
    return value * 256 + b1, pos + 1
  elseif psize == 1 then
    local b1, b2 = str_byte(data, pos, pos + 1)
    if not b2 then
      error('unexpected end of data')
    end
    return 2048 + value * 65536 + b1 * 256 + b2, pos + 2
  elseif psize == 2 then
    local b1, b2, b3 = str_byte(data, pos, pos + 2)
    if not b3 then
      error('unexpected end of data')
    end
    return 526336 + value * 16777216 + b1 * 65536 + b2 * 256 + b3, pos + 3
  end

  local b1, b2, b3, b4 = str_byte(data, pos, pos + 3)
  if not b4 then
    error('unexpected end of data')
  end
  return b1 * 16777216 + b2 * 65536 + b3 * 256 + b4, pos + 4
end

local function check_bounds(data, pos, size)
  if pos + size - 1 > #data then
    error('unexpected end of data')
  end
end

local function read_uint(data, pos, size)
  check_bounds(data, pos, size)
  -- Values that do not fit an integer are returned as floats: that matters for
  -- Lua 5.3+ only, where an integer would silently wrap around
  local x = size > 6 and 0.0 or 0
  for i = pos, pos + size - 1 do
    x = x * 256 + str_byte(data, i)
  end
  return x
end

local function read_double(data, pos)
  check_bounds(data, pos, 8)
  local b1, b2, b3, b4, b5, b6, b7, b8 = str_byte(data, pos, pos + 7)
  local sign = b1 >= 128 and -1 or 1
  local exponent = (b1 % 128) * 16 + floor(b2 / 16)
  local mantissa = (b2 % 16) * 281474976710656 + b3 * 1099511627776 + b4 * 4294967296 +
      b5 * 16777216 + b6 * 65536 + b7 * 256 + b8

  if exponent == 0 then
    return sign * mantissa * 2 ^ -1074
  elseif exponent == 2047 then
    if mantissa == 0 then
      return sign * math.huge
    end
    return 0 / 0
  end

  return sign * (1 + mantissa / 4503599627370496) * 2 ^ (exponent - 1023)
end

local function read_float(data, pos)
  check_bounds(data, pos, 4)
  local b1, b2, b3, b4 = str_byte(data, pos, pos + 3)
  local sign = b1 >= 128 and -1 or 1
  local exponent = (b1 % 128) * 2 + floor(b2 / 128)
  local mantissa = (b2 % 128) * 65536 + b3 * 256 + b4

  if exponent == 0 then
    return sign * mantissa * 2 ^ -149
  elseif exponent == 255 then
    if mantissa == 0 then
      return sign * math.huge
    end
    return 0 / 0
  end

  return sign * (1 + mantissa / 8388608) * 2 ^ (exponent - 127)
end

-- Decodes a field at the given position, following the pointers
-- Returns the value and the position right after the field
local function decode(data, base, pos, depth)
  if depth > max_depth then
    error('data structure is nested too deeply')
  end

  local dtype, size
  dtype, size, pos = read_control(data, pos)

  if dtype == T_POINTER then
    local offset
    offset, pos = read_pointer(data, pos, size)
    return (decode(data, base, base + offset, depth + 1)), pos
  elseif dtype == T_STRING or dtype == T_BYTES then
    check_bounds(data, pos, size)
    return str_sub(data, pos, pos + size - 1), pos + size
  elseif dtype == T_MAP then
    local res = {}
    for _ = 1, size do
      local key, value
      key, pos = decode(data, base, pos, depth + 1)
      if type(key) ~= 'string' then
        error('map key is not a string')
      end
      value, pos = decode(data, base, pos, depth + 1)
      res[key] = value
    end
    return res, pos
  elseif dtype == T_ARRAY then
    local res = {}
    for i = 1, size do
      res[i], pos = decode(data, base, pos, depth + 1)
    end
    return res, pos
  elseif dtype == T_UINT16 or dtype == T_UINT32 or dtype == T_UINT64 or dtype == T_UINT128 then
    return read_uint(data, pos, size), pos + size
  elseif dtype == T_INT32 then
    local x = read_uint(data, pos, size)
    if size == 4 and x >= 2147483648 then
      x = x - 4294967296
    end
    return x, pos + size
  elseif dtype == T_BOOLEAN then
    return size ~= 0, pos
  elseif dtype == T_DOUBLE then
    if size ~= 8 then
      error('invalid size of a double')
    end
    return read_double(data, pos), pos + 8
  elseif dtype == T_FLOAT then
    if size ~= 4 then
      error('invalid size of a float')
    end
    return read_float(data, pos), pos + 4
  end

  error('unsupported data type: ' .. tostring(dtype))
end

-- Returns the position right after a field without decoding it
local function skip(data, pos, depth)
  if depth > max_depth then
    error('data structure is nested too deeply')
  end

  local dtype, size
  dtype, size, pos = read_control(data, pos)

  if dtype == T_POINTER then
    return pos + floor(size / 8) + 1
  elseif dtype == T_MAP then
    for _ = 1, size * 2 do
      pos = skip(data, pos, depth + 1)
    end
    return pos
  elseif dtype == T_ARRAY then
    for _ = 1, size do
      pos = skip(data, pos, depth + 1)
    end
    return pos
  elseif dtype == T_BOOLEAN then
    return pos
  end

  check_bounds(data, pos, size)
  return pos + size
end

-- Decodes merely the element addressed by the path: the rest is skipped
local function decode_path(data, base, pos, path)
  for i = 1, #path do
    local key = path[i]
    local dtype, size
    dtype, size, pos = read_control(data, pos)

    local hops = 0
    while dtype == T_POINTER do
      hops = hops + 1
      if hops > max_depth then
        error('chain of pointers is too long')
      end
      dtype, size, pos = read_control(data, base + read_pointer(data, pos, size))
    end

    if dtype == T_MAP then
      local found = false
      for _ = 1, size do
        local map_key
        map_key, pos = decode(data, base, pos, 1)
        if map_key == key then
          found = true
          break
        end
        pos = skip(data, pos, 1)
      end
      if not found then
        return nil
      end
    elseif dtype == T_ARRAY then
      if type(key) ~= 'number' or key < 1 or key > size then
        return nil
      end
      for _ = 1, key - 1 do
        pos = skip(data, pos, 1)
      end
    else
      return nil
    end
  end

  return (decode(data, base, pos, 1))
end

-- Walks the search tree using the bits of the octets
-- Returns the last record seen and the number of the bits consumed
local function walk(db, node, octets)
  local data, read_record, node_count = db.data, db.read_record, db.node_count
  local depth = 0

  for i = 1, #octets do
    local octet = octets[i]
    for j = 1, 8 do
      local mask = bit_masks[j]
      local right = octet >= mask
      if right then
        octet = octet - mask
      end
      node = read_record(data, node, right)
      depth = depth + 1
      if node >= node_count then
        return node, depth
      end
    end
  end

  return node, depth
end

local mmdb_methods = {}
local mmdb_mt = {
  __index = mmdb_methods,
}

--[[[
-- @method db:find(ip)
-- Finds a data record for an IP address
-- @param {rspamd_ip|table} ip address as `rspamd_ip` object or as a table of 4 or 16 octets
-- @return {number,number} offset of the data record (to be used with `get` and
-- `decode` methods) and the length of the matching network prefix, or nil if
-- there is no data for this address
--]]
function mmdb_methods:find(ip)
  local octets = ip
  if type(ip) ~= 'table' then
    octets = ip:to_table()
  end
  if not octets then
    return nil
  end

  local node_count = self.node_count
  local node, depth = 0, 0

  if #octets == 4 then
    if self.ip_version == 6 then
      -- IPv4 addresses live in ::/96 of an IPv6 tree
      node = self.ipv4_start
    end
  elseif #octets ~= 16 or self.ip_version ~= 6 then
    return nil
  end

  if node < node_count then
    node, depth = walk(self, node, octets)
  end

  local offset = node - node_count - data_separator_size
  if offset < 0 then
    -- No data for this address (or a broken tree with no leaf on that path)
    return nil
  end

  return offset, depth
end

--[[[
-- @method db:get(offset, path)
-- Decodes a single element of a data record, e.g. `db:get(offset, {'country', 'iso_code'})`.
-- That is much cheaper than decoding of the whole record.
-- @param {number} offset offset returned by `find` method
-- @param {table} path list of the map keys (strings) and array indexes (numbers, 1-based)
-- @return {any} decoded value, or nil if there is no such element; nil and an
-- error message are returned if the database is broken
--]]
function mmdb_methods:get(offset, path)
  local ok, res = pcall(decode_path, self.data, self.data_start, self.data_start + offset, path)
  if not ok then
    return nil, res
  end
  return res
end

--[[[
-- @method db:decode(offset)
-- Decodes the whole data record
-- @param {number} offset offset returned by `find` method
-- @return {any} decoded record; nil and an error message are returned if the database is broken
--]]
function mmdb_methods:decode(offset)
  local ok, res = pcall(decode, self.data, self.data_start, self.data_start + offset, 1)
  if not ok then
    return nil, res
  end
  return res
end

--[[[
-- @method db:lookup(ip)
-- Finds and decodes the whole data record for an IP address
-- @param {rspamd_ip|table} ip address as `rspamd_ip` object or as a table of 4 or 16 octets
-- @return {any,number} decoded record and the length of the matching network
-- prefix, or nil if there is no data for this address
--]]
function mmdb_methods:lookup(ip)
  local offset, prefix_len = self:find(ip)
  if not offset then
    return nil
  end

  local res, err = self:decode(offset)
  if res == nil then
    return nil, err
  end

  return res, prefix_len
end

--[[[
-- @function lua_mmdb.load(data)
-- Creates a database object from the content of a mmdb file
-- @param {string|rspamd_text} data content of a file
-- @return {table} database object, or nil and an error message
--]]
local function load_db(data)
  if type(data) == 'userdata' then
    data = tostring(data)
  end
  if type(data) ~= 'string' then
    return nil, 'invalid data type: ' .. type(data)
  end

  -- The metadata starts after the last occurrence of the marker
  local meta_start
  local s, e = str_find(data, metadata_marker, math.max(1, #data - metadata_max_size), true)
  while s do
    meta_start = e + 1
    s, e = str_find(data, metadata_marker, e + 1, true)
  end
  if not meta_start then
    return nil, 'not a MaxMind DB: no metadata found'
  end

  local ok, meta = pcall(decode, data, meta_start, meta_start, 1)
  if not ok then
    return nil, 'cannot decode metadata: ' .. tostring(meta)
  end
  if type(meta) ~= 'table' or type(meta.node_count) ~= 'number' or
      type(meta.record_size) ~= 'number' or type(meta.ip_version) ~= 'number' then
    return nil, 'invalid metadata'
  end
  if meta.binary_format_major_version ~= 2 then
    return nil, 'unsupported format version: ' .. tostring(meta.binary_format_major_version)
  end
  if meta.ip_version ~= 4 and meta.ip_version ~= 6 then
    return nil, 'unsupported IP version: ' .. tostring(meta.ip_version)
  end

  local read_record = record_readers[meta.record_size]
  if not read_record then
    return nil, 'unsupported record size: ' .. tostring(meta.record_size)
  end

  local tree_size = meta.node_count * floor(meta.record_size / 4)
  local data_start = tree_size + data_separator_size + 1
  if data_start > meta_start - #metadata_marker then
    return nil, 'search tree is larger than the file'
  end

  local db = setmetatable({
    data = data,
    metadata = meta,
    node_count = meta.node_count,
    ip_version = meta.ip_version,
    read_record = read_record,
    -- Position of the first byte of the data section
    data_start = data_start,
    ipv4_start = 0,
  }, mmdb_mt)

  if meta.ip_version == 6 and meta.node_count > 0 then
    -- Find the root of the IPv4 subtree once: 96 zero bits from the root. It might
    -- be not a node if the tree has no dedicated IPv4 part: `find` handles that.
    db.ipv4_start = walk(db, 0, { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 })
  end

  return db
end

exports.load = load_db

--[[[
-- @function lua_mmdb.open(path)
-- Reads a mmdb file and creates a database object from it
-- @param {string} path path to a file
-- @return {table} database object, or nil and an error message
--]]
exports.open = function(path)
  local fd, err = io.open(path, 'rb')
  if not fd then
    return nil, err
  end

  local data = fd:read('*a')
  fd:close()
  if not data then
    return nil, 'cannot read ' .. path
  end

  return load_db(data)
end

return exports
