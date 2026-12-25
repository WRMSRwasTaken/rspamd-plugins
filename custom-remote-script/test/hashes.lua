-- For the tests: rspamd_cryptobox_hash with md5, sha1, sha256 and sha512, for the
-- integers of Lua 5.3 and later
local K512 = {
  0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538,
  0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe,
  0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
  0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
  0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab,
  0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
  0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed,
  0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
  0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
  0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53,
  0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373,
  0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
  0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c,
  0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6,
  0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
  0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}
local H512 = {
  0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
  0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

local function pad(data, block, length_format, length_size)
  local zeros = (block - (#data + 1 + length_size) % block) % block
  return data .. '\128' .. ('\0'):rep(zeros + length_size - 8) .. string.pack(length_format, #data * 8)
end

-- SHA-2: with 32 or 64 bits per word
local function sha2(bits)
  local size, mask, rounds = bits // 8, bits == 32 and 0xffffffff or -1, bits == 32 and 64 or 80
  local r = bits == 32 and { 7, 18, 3, 17, 19, 10, 6, 11, 25, 2, 13, 22 } or { 1, 8, 7, 19, 61, 6, 14, 18, 41, 28, 34, 39 }
  local function turn(x, n) return ((x >> n) | (x << (bits - n))) & mask end
  local K, H = {}, {}
  for i = 1, rounds do K[i] = bits == 32 and K512[i] >> 32 or K512[i] end
  for i = 1, 8 do H[i] = bits == 32 and H512[i] >> 32 or H512[i] end
  return function(data)
    data = pad(data, 16 * size, '>I8', 2 * size)
    local h = { table.unpack(H) }
    for at = 1, #data, 16 * size do
      local w = { string.unpack('>' .. ('I' .. size):rep(16), data, at) }
      for i = 17, rounds do
        local a, b = w[i - 15], w[i - 2]
        w[i] = (w[i - 16] + (turn(a, r[1]) ~ turn(a, r[2]) ~ (a >> r[3])) + w[i - 7] +
          (turn(b, r[4]) ~ turn(b, r[5]) ~ (b >> r[6]))) & mask
      end
      local v = { table.unpack(h) }
      for i = 1, rounds do
        local e, a = v[5], v[1]
        local t = v[8] + (turn(e, r[7]) ~ turn(e, r[8]) ~ turn(e, r[9])) + ((e & v[6]) ~ (~e & v[7])) + K[i] + w[i]
        local u = (turn(a, r[10]) ~ turn(a, r[11]) ~ turn(a, r[12])) + ((a & v[2]) ~ (a & v[3]) ~ (v[2] & v[3]))
        v = { (t + u) & mask, a, v[2], v[3], (v[4] + t) & mask, e, v[6], v[7] }
      end
      for i = 1, 8 do h[i] = (h[i] + v[i]) & mask end
    end
    return string.pack('>' .. ('I' .. size):rep(8), table.unpack(h))
  end
end

local function turn32(x, n) return ((x << n) | (x >> (32 - n))) & 0xffffffff end

local function sha1(data)
  data = pad(data, 64, '>I8', 8)
  local h = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 }
  for at = 1, #data, 64 do
    local w = { string.unpack('>' .. ('I4'):rep(16), data, at) }
    for i = 17, 80 do w[i] = turn32(w[i - 3] ~ w[i - 8] ~ w[i - 14] ~ w[i - 16], 1) end
    local a, b, c, d, e = table.unpack(h)
    for i = 1, 80 do
      local f, k
      if i <= 20 then f, k = (b & c) | (~b & d), 0x5a827999
      elseif i <= 40 then f, k = b ~ c ~ d, 0x6ed9eba1
      elseif i <= 60 then f, k = (b & c) | (b & d) | (c & d), 0x8f1bbcdc
      else f, k = b ~ c ~ d, 0xca62c1d6 end
      a, b, c, d, e = (turn32(a, 5) + f + e + k + w[i]) & 0xffffffff, a, turn32(b, 30), c, d
    end
    for i, x in ipairs({ a, b, c, d, e }) do h[i] = (h[i] + x) & 0xffffffff end
  end
  return string.pack('>I4I4I4I4I4', table.unpack(h))
end

local function md5(data)
  data = pad(data, 64, '<I8', 8)
  local s = { { 7, 12, 17, 22 }, { 5, 9, 14, 20 }, { 4, 11, 16, 23 }, { 6, 10, 15, 21 } }
  local h = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 }
  for at = 1, #data, 64 do
    local w = { string.unpack('<' .. ('I4'):rep(16), data, at) }
    local a, b, c, d = table.unpack(h)
    for i = 0, 63 do
      local f, g
      if i < 16 then f, g = (b & c) | (~b & d), i
      elseif i < 32 then f, g = (d & b) | (~d & c), (5 * i + 1) % 16
      elseif i < 48 then f, g = b ~ c ~ d, (3 * i + 5) % 16
      else f, g = c ~ (b | (~d & 0xffffffff)), 7 * i % 16 end
      local sum = (a + f + math.floor(math.abs(math.sin(i + 1)) * 2 ^ 32) + w[g + 1]) & 0xffffffff
      a, b, c, d = d, (b + turn32(sum, s[i // 16 + 1][i % 4 + 1])) & 0xffffffff, b, c
    end
    for i, x in ipairs({ a, b, c, d }) do h[i] = (h[i] + x) & 0xffffffff end
  end
  return string.pack('<I4I4I4I4', table.unpack(h))
end

local kinds = { md5 = md5, sha1 = sha1, sha256 = sha2(32), sha512 = sha2(64) }
local function create_specific(kind, data)
  local h = { data = data or '' }
  function h:reset() self.data, self.done = '', nil return self end
  function h:update(more)
    assert(not self.done, 'hash is already finalized')
    self.data = self.data .. more
    return self
  end
  function h:bin()
    self.done = self.done or assert(kinds[kind], 'invalid hash type')(self.data)
    return self.done
  end
  return h
end

local answers = {
  md5 = '887f30b43b2867f4a9accceee7d16e6c',
  sha1 = 'e61cfffe0d9195a525fc6cf06ca2d77119c24a40',
  sha256 = 'c2a908d98f5df987ade41b5fce213067efbcc21e',
  sha512 = '4b11459c33f52a22ee8236782714c150a3b2c609',
}
for kind, answer in pairs(answers) do
  local hex = create_specific(kind, ('a'):rep(200)):bin():gsub('.', function(x) return ('%02x'):format(x:byte()) end)
  assert(hex:sub(1, 40) == answer, 'wrong ' .. kind)
end

return { create_specific = create_specific }
