-- Writes MaxMind DB files into strings, for the tests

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

return {
  build = build,
  control = control,
  enc = enc,
}
