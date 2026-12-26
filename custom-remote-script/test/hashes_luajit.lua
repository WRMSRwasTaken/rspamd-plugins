-- For the tests: rspamd_cryptobox_hash for LuaJIT, with the hashes of OpenSSL 3.
-- hashes.lua needs the integers of Lua 5.3
local ffi = require "ffi"
ffi.cdef [[
  const void *EVP_get_digestbyname(const char *name);
  int EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size, const void *type, void *impl);
]]
local crypto = ffi.load('libcrypto.so.3')

local function digest(kind, data)
  local out, size = ffi.new('unsigned char[64]'), ffi.new('unsigned int[1]')
  assert(crypto.EVP_Digest(data, #data, out, size, crypto.EVP_get_digestbyname(kind), nil) == 1, 'invalid hash type')
  return ffi.string(out, size[0])
end

local function create_specific(kind, data)
  local h = { data = data or '' }
  function h:reset() self.data, self.done = '', nil return self end
  function h:update(more)
    assert(not self.done, 'hash is already finalized')
    self.data = self.data .. more
    return self
  end
  function h:bin()
    self.done = self.done or digest(kind, self.data)
    return self.done
  end
  return h
end

return { create_specific = create_specific }
