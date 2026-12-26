# Rspamd plugins

Three Lua plugins for [Rspamd](https://rspamd.com). custom-gpt needs
custom-remote-script; the others work on their own.

- **custom-gpt**: asks one model on a local LLM server (llama.cpp or anything
  else with an OpenAI-compatible API) about each message. It also shows the
  model the text and links of attached files, and what custom-remote-script has
  found in them. Based on the gpt plugin of Rspamd.
- **custom-remote-script**: adds symbols for HTML and SVG attachments that load
  a script from another host or send the reader to one, also if the address is
  hidden (base64, pieces, loops, AES with the key in the file). The addresses
  are passed on to the DNS lists (SURBL, URIBL...). With `add_symbols = false`
  it only searches for custom-gpt, and `detect` turns each part of the search
  on or off.
- **custom-asn**: looks up the network (ASN) and country of the sender in local
  MaxMind DB files instead of DNS. Replaces the asn plugin of Rspamd, with the
  same symbols. `lua_mmdb.lua` is its reader for these files.

Symbols of custom-remote-script:

| Symbol | Default score |
|---|---|
| `ATTACHMENT_REMOTE_SCRIPT` | 5 |
| `ATTACHMENT_META_REFRESH` | 5 |
| `ATTACHMENT_SCRIPT_REDIRECT` | 3 |

The configuration file of each plugin describes its settings.

The plugins are young: the tests below pass, but they have seen little use on
real mail servers so far. Watch the log and the symbols after installing them.

## Requirements

- A current version of Rspamd
- custom-gpt: an LLM server. Mail contents are sent to it, so run your own
- custom-asn: the GeoLite2 files from MaxMind (free account)

## Install

Copy the files of the plugins you want to the folders of the same name in
`/etc/rspamd`.

custom-gpt: set `url` in `gpt_custom.conf` to your own LLM server, and install
custom-remote-script too. Check the scores in `extra_symbols` as well: 30 points
for phishing, scam and unwanted mail are enough to reject a message.

    cp custom-gpt/plugins.d/gpt_custom.lua /etc/rspamd/plugins.d/
    cp custom-gpt/modules.local.d/gpt_custom.conf /etc/rspamd/modules.local.d/
    cp custom-gpt/local.d/url_redirector.conf /etc/rspamd/local.d/

custom-remote-script:

    cp custom-remote-script/plugins.d/remote_script.lua /etc/rspamd/plugins.d/
    cp custom-remote-script/modules.local.d/remote_script.conf /etc/rspamd/modules.local.d/

custom-asn: needs the GeoLite2 files, see `asn_mmdb.conf`, and
`enabled = false;` in `/etc/rspamd/local.d/asn.conf`.

    mkdir -p /etc/rspamd/lua
    cp custom-asn/lua/lua_mmdb.lua /etc/rspamd/lua/
    cp custom-asn/plugins.d/asn_mmdb.lua /etc/rspamd/plugins.d/
    cp custom-asn/modules.local.d/asn_mmdb.conf /etc/rspamd/modules.local.d/

Then:

    rspamadm configtest && systemctl restart rspamd

## Tests

They run with LuaJIT or Lua 5.3 and later, and stand-ins for the Rspamd modules:

    lua custom-gpt/test/gpt_custom_test.lua
    lua custom-remote-script/test/remote_script_test.lua
    lua custom-asn/test/lua_mmdb_test.lua

GitHub runs them for each change, with LuaJIT and Lua 5.4, and luacheck.

## License

Apache License 2.0, see [LICENSE.md](LICENSE.md).
