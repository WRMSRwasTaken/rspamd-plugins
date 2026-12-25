--[[
Finds HTML and SVG attachments that load a script from another host, or that
send the reader to another host with a meta refresh or a script.

Such a file runs foreign code or opens a foreign page as soon as it is opened
in a browser: a common way to deliver phishing pages as a fake invoice or
document.

HTML files are read with the HTML parser of Rspamd. For SVG files the result
of its SVG reader (lua_content) is used, including the HTML pages embedded in
them. The source of both is also searched for script tags that another script
writes or creates, also if it puts the address together from pieces, and for
those in base64 data: data: addresses and strings such as the argument of
atob(). gpt_custom has the same search, so that each plugin works without the
other: keep them in step.

Redirects are searched in the same places. Rspamd has a symbol for the
usual meta refresh in HTML files, HTML_META_REFRESH_URL: those are left out
here, so that they are not scored twice.

The addresses are also added to the links of the message: Rspamd does not look
at them in HTML files. This is why the check is a prefilter: url_redirector and
the DNS lists (SURBL, URIBL...) run later and check them like any other link.

What the search has found is kept for the time the message is processed, so
that gpt_custom does not search the same files again (see scan_source()).

Requires lua_script_search.lua in the Lua path: /etc/rspamd/lua/lua_script_search.lua

Tests: custom-remote-script/test/remote_script_test.lua
]] --

local N = "remote_script"

if confighelp then
  rspamd_config:add_example(nil, N,
    "Finds HTML and SVG attachments that load a script from another host",
    [[
  remote_script {
    # Symbol to insert, with the hosts as options
    symbol = "ATTACHMENT_REMOTE_SCRIPT";
    score = 5.0;
    # Symbol for a hidden or oddly written meta refresh to another host
    redirect_symbol = "ATTACHMENT_META_REFRESH";
    redirect_score = 5.0;
    # Symbol for a script that opens a page of another host (location = "...",
    # link.click()) or sends a form to one (form.submit())
    script_redirect_symbol = "ATTACHMENT_SCRIPT_REDIRECT";
    script_redirect_score = 3.0;
    # Hosts that are not reported (list or map)
    ignore_hosts = [];
  }
  ]])
  return
end

local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"
local lua_content = require "lua_content"
local lua_maps = require "lua_maps"
local lua_util = require "lua_util"
local rspamd_url = require "rspamd_url"
local script_search = require "lua_script_search"

local MAX_ROUNDS = script_search.MAX_ROUNDS
local attribute = script_search.attribute
local each_tag = script_search.each_tag
local entity = script_search.entity
local unescape_tag = script_search.unescape_tag
local unpack_source = script_search.unpack_source

local E = {}

local settings = {
  symbol = 'ATTACHMENT_REMOTE_SCRIPT',
  score = 5.0,
  redirect_symbol = 'ATTACHMENT_META_REFRESH',
  redirect_score = 5.0,
  script_redirect_symbol = 'ATTACHMENT_SCRIPT_REDIRECT',
  script_redirect_score = 3.0,
  max_hosts = 10, -- hosts listed as options, per symbol
  inject_urls = true, -- have the addresses checked like other links
  max_urls = 20, -- addresses added to the links, per message
  -- Limits of the search in the source, for all attachments of a message
  max_scan_bytes = 1048576,
  max_base64_blobs = 10, -- base64 data decoded
}

local ignore_hosts

-- The host of a script or redirect, nil if the address is not remote. Read as
-- browsers do: control characters are dropped, a backslash is a slash and the
-- number of slashes after the scheme does not matter. Second result: the
-- address written in the usual way, nil if a part of the host is not known
local function remote_host(src)
  src = src:gsub('%c', ''):gsub('^%s+', ''):sub(1, 2048):gsub('%s+$', ''):gsub('\\', '/')
  local scheme, rest = src:match('^([Hh][Tt][Tt][Pp][Ss]?):/*(.*)$')
  rest = rest or src:match('^//+(.*)$')
  local authority = rest and rest:match('^[^/?#]+')
  if not authority then
    return nil
  end
  -- Without user:password@, port and the final dot
  local host = authority:lower():gsub('^.*@', ''):gsub(':%d*$', ''):gsub('%.$', '')
  -- Quotes or + are left of code that puts an address together: such addresses
  -- come from follow_strings(). {location.host} is no other host
  if host == '' or host:find('["\'`%s+]') or host:find('location.host', 1, true) then
    return nil
  end
  if authority:find('{', 1, true) then
    return host
  end
  -- Up to the first part that is not known: https://host.example/?id={id}
  return host, (scheme or 'https'):lower() .. '://' .. rest:gsub('&amp;', '&'):match('^[^%s"\'`<>{]*')
end

-- Calls add(src) for each <script src=...> written in `text`. An SVG has the
-- address in href or xlink:href
local function scan_script_tags(text, add)
  each_tag(text, '[Ss][Cc][Rr][Ii][Pp][Tt]', function(tag)
    local attrs = unescape_tag(tag)
    local src = attribute(attrs, '[%s/"\'][Ss][Rr][Cc]') or attribute(attrs, '[%s/"\':][Hh][Rr][Ee][Ff]')
    if src then
      add(src)
    end
  end)
end

-- The address in the content of a meta refresh, nil if there is none. Read as
-- browsers do: "0; url=address", but also "0;address" or "0, URL = 'address'"
local function refresh_address(http_equiv, content)
  if not http_equiv or not content or not http_equiv:lower():find('^%s*refresh%s*$') then
    return nil
  end
  local rest = content:gsub('&(#?%w+);', entity):match('^%s*[%d.]+%s*[;,%s]%s*(.*)$')
  if not rest then
    return nil
  end
  rest = rest:match('^[Uu][Rr][Ll]%s*=%s*(.*)$') or rest
  local _, quoted = rest:match('^(["\'])(.-)%1')
  return quoted or rest:match('^["\']?(.*)$')
end

-- Calls add(address, usual) for each meta refresh written in `text`; `usual`
-- is true if it has the form that HTML_META_REFRESH_URL looks for
local function scan_refresh_tags(text, add)
  -- An SVG can write it as <html:meta>
  each_tag(text, '%w*:?[Mm][Ee][Tt][Aa]', function(tag)
    local usual = tag:lower():find('^%s+http%-equiv="refresh"%s+content="%d+%s*;%s*url=') ~= nil
    local unescaped = unescape_tag(tag)
    -- As it is first: content="0; url=&quot;...&quot;" has quotes in quotes
    for _, attrs in ipairs({ tag, unescaped ~= tag and unescaped or nil }) do
      local address = refresh_address(attribute(attrs, '[%s/"\'][Hh][Tt][Tt][Pp]%-[Ee][Qq][Uu][Ii][Vv]'),
        attribute(attrs, '[%s/"\'][Cc][Oo][Nn][Tt][Ee][Nn][Tt]'))
      if address then
        add(address, usual)
      end
    end
  end)
end

-- Searches the source of a file (rspamd_text), its base64 data and the strings
-- its scripts put together. `limits` holds what is left of the limits of the
-- message. Calls add(src) for scripts, add_refresh(address, usual) for meta
-- refresh tags and add_redirect(address) for redirects by a script.
-- limits.searched[key] is set for gpt_custom: what was found, and the limits it
-- was found with
local function scan_source(key, content, limits, add, add_refresh, add_redirect)
  if not content or content:len() == 0 or limits.bytes <= 0 then
    return
  end
  local source = content:span(1, math.min(content:len(), limits.bytes)):str()
  limits.bytes = limits.bytes - #source
  local found = unpack_source(source, limits.blobs, limits.rounds)
  limits.searched[key] = { found = found, bytes = #source, max_blobs = limits.blobs }
  limits.blobs = limits.blobs - #found.blobs

  scan_script_tags(source, add)
  scan_refresh_tags(source, add_refresh)
  for _, texts in ipairs({ found.blobs, found.strings }) do
    for _, text in ipairs(texts) do
      scan_script_tags(text, add)
      scan_refresh_tags(text, function(address)
        add_refresh(address, false)
      end)
    end
  end
  for _, src in ipairs(found.srcs) do
    add(src)
  end
  for _, addresses in ipairs({ found.redirects, found.opened, found.sent }) do
    for _, address in ipairs(addresses) do
      add_redirect(address)
    end
  end
end

-- The source of an SVG part, unpacked if it is an SVGZ
local function svg_source(part)
  local content = part:get_content()
  if content and content:len() > 2 and content:span(1, 2):str() == '\31\139' then
    local ok, unpacked = pcall(rspamd_util.gzip_decompress, content, 4 * 1024 * 1024)
    return ok and unpacked or nil
  end
  return content
end

local function check_html(text_part, add, add_refresh)
  local html = text_part:get_html()
  if html then
    html:foreach_tag('script', function(tag)
      add(tag:get_attribute('src'))
    end)
    html:foreach_tag('meta', function(tag)
      add_refresh(refresh_address(tag:get_attribute('http-equiv'), tag:get_attribute('content')))
    end)
  end
end

-- Returns true if there are scripts whose address is not known
local function check_svg(part, data, limits, add, add_refresh, add_redirect)
  local listed, addresses, seen = 0, 0, {}
  local function count_and_add(src)
    -- The SVG reader returns //host as https://host
    local key = src:gsub('^[Hh][Tt][Tt][Pp][Ss]?:', '')
    if remote_host(src) and not seen[key] then
      seen[key] = true
      addresses = addresses + 1
    end
    add(src)
  end

  for _, resource in ipairs(data.resources or E) do
    if resource.kind == 'script' then
      listed = listed + 1
      count_and_add(resource.url)
    end
  end
  scan_source('svg' .. part:get_id(), svg_source(part), limits, count_and_add, add_refresh, add_redirect)

  -- Counted by the reader but not found: in an SVG inside the SVG, or after
  -- many resources
  return (data.external_scripts or 0) > math.max(listed, addresses)
end

-- Returns a list of hosts and the function that adds the host of an address
-- to it: once, and only if it is remote and not ignored. Calls on_url(url) for
-- the address of each of these hosts
local function host_list(on_url)
  local hosts, seen = {}, {}
  return hosts, function(address)
    local host, url
    if address then
      host, url = remote_host(address)
    end
    if not host then
      return
    end
    if seen[host] == nil then
      seen[host] = not (ignore_hosts and ignore_hosts:get_key(host))
      if seen[host] then
        hosts[#hosts + 1] = host
      end
    end
    if url and seen[host] then
      on_url(url)
    end
  end
end

-- Returns the function that adds an address to the links of the message, as
-- lua_content does with links in documents
local function url_injector(task)
  local count, seen = 0, {}
  return function(address)
    if not settings.inject_urls or count >= settings.max_urls or seen[address] then
      return
    end
    seen[address] = true
    local ok, url = pcall(rspamd_url.create, task:get_mempool(), address, { 'content' })
    if ok and url then
      count = count + 1
      task:inject_url(url)
    end
  end
end

local function insert_hosts(task, symbol, hosts)
  if #hosts > 0 then
    local options = {}
    for i = 1, math.min(#hosts, settings.max_hosts) do
      options[i] = hosts[i]
    end
    task:insert_result(symbol, 1.0, options)
  end
end

local function remote_script_check(task)
  local inject = url_injector(task)
  local hosts, add = host_list(inject)
  local refreshes, add_refresh = host_list(inject)
  local redirects, add_redirect = host_list(inject)
  local unlisted = false
  local limits = {
    bytes = settings.max_scan_bytes,
    blobs = settings.max_base64_blobs,
    rounds = { left = MAX_ROUNDS },
    searched = {},
  }

  -- Hosts HTML_META_REFRESH_URL is inserted for. It only reads HTML files
  local scored = {}
  local function add_html_refresh(address, usual)
    local host = usual and remote_host(address)
    if host then
      scored[host] = true
    end
    add_refresh(address)
  end

  local svg_parts = {}
  for _, part in ipairs(task:get_parts() or E) do
    -- A file name is enough: an inline part with a Content-Id is not an
    -- attachment for Rspamd, but mail clients still offer to open it
    if part:is_attachment() or part:get_filename() then
      local text_part = part:get_text()
      if text_part and text_part:is_html() then
        check_html(text_part, add, add_refresh)
        scan_source('html' .. part:get_id(), text_part:get_content('raw_utf'), limits, add, add_html_refresh, add_redirect)
      end

      local data = lua_content.get_specific(part, task)
      if type(data) == 'table' and data.tag == 'svg' then
        svg_parts[part:get_id()] = true
        unlisted = check_svg(part, data, limits, add, add_refresh, add_redirect) or unlisted
      end
    end
  end

  -- HTML pages embedded in an SVG are parsed as parts of their own
  if next(svg_parts) then
    for _, text_part in ipairs(task:get_text_parts(true) or E) do
      local part = text_part:get_mimepart()
      local parent = part:is_injected() and part:get_parent()
      if parent and svg_parts[parent:get_id()] and text_part:is_html() then
        check_html(text_part, add, add_refresh)
      end
    end
  end

  if next(limits.searched) then
    task:cache_set('remote_script_searched', limits.searched)
  end

  if unlisted then
    hosts[#hosts + 1] = 'embedded'
  end
  insert_hosts(task, settings.symbol, hosts)

  local unscored = {}
  for _, host in ipairs(refreshes) do
    if not scored[host] then
      unscored[#unscored + 1] = host
    end
  end
  insert_hosts(task, settings.redirect_symbol, unscored)
  insert_hosts(task, settings.script_redirect_symbol, redirects)
end

local opts = rspamd_config:get_all_opt(N)
if not opts then
  lua_util.disable_module(N, 'config')
  return
end

settings = lua_util.override_defaults(settings, opts)
settings.max_hosts = tonumber(settings.max_hosts) or 10
settings.max_urls = tonumber(settings.max_urls) or 20
settings.max_scan_bytes = tonumber(settings.max_scan_bytes) or 1048576
settings.max_base64_blobs = tonumber(settings.max_base64_blobs) or 10

if settings.ignore_hosts then
  ignore_hosts = lua_maps.map_add_from_ucl(settings.ignore_hosts, 'set',
    'Hosts ignored by ' .. N)
  if not ignore_hosts then
    rspamd_logger.errx(rspamd_config, 'cannot load ignore_hosts: all hosts are reported')
  end
end

local id = rspamd_config:register_symbol({
  name = settings.symbol,
  type = 'prefilter',
  priority = lua_util.symbols_priorities.medium + 1, -- before url_redirector
  callback = remote_script_check,
  score = tonumber(settings.score) or 5.0,
  group = 'phishing',
  description = 'HTML or SVG attachment loads a script from another host',
})
rspamd_config:register_symbol({
  name = settings.redirect_symbol,
  type = 'virtual',
  parent = id,
  score = tonumber(settings.redirect_score) or 5.0,
  group = 'phishing',
  description = 'HTML or SVG attachment has a hidden meta refresh to another host',
})
rspamd_config:register_symbol({
  name = settings.script_redirect_symbol,
  type = 'virtual',
  parent = id,
  score = tonumber(settings.script_redirect_score) or 3.0,
  group = 'phishing',
  description = 'HTML or SVG attachment has a script that opens or sends a form to another host',
})
