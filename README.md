# Rspamd plugins

Three Lua plugins for [Rspamd](https://rspamd.com). They work without each
other. If both custom-remote-script and custom-gpt are loaded, attachments are
searched for hidden addresses only once.

- **custom-gpt**: asks one model on a local LLM server (llama.cpp or anything
  else with an OpenAI-compatible API) about each message. It also shows the
  model the text and links of attached files. Based on the gpt plugin of Rspamd.
- **custom-remote-script**: adds symbols for HTML and SVG attachments that load
  a script from another host or send the reader to one, also if the address is
  hidden (base64, pieces, loops, AES with the key in the file). The addresses
  are passed on to the DNS lists (SURBL, URIBL...).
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

`shared/lua/lua_script_search.lua` is the search in scripts that custom-gpt and
custom-remote-script both need. They do not load without it.

## Install

Copy the files of the plugins you want to the folders of the same name in
`/etc/rspamd`.

For custom-gpt and custom-remote-script:

    mkdir -p /etc/rspamd/lua
    cp shared/lua/lua_script_search.lua /etc/rspamd/lua/

custom-gpt: set `url` in `gpt_custom.conf` to your own LLM server.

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

They run with plain Lua 5.3 or later and stand-ins for the Rspamd modules:

    lua custom-gpt/test/gpt_custom_test.lua
    lua custom-remote-script/test/remote_script_test.lua

## License

Apache License 2.0, see [LICENSE.md](LICENSE.md).
