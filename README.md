# Rspamd plugins

Three Lua plugins for [Rspamd](https://rspamd.com). Each has a README with its
installation, symbols and options.

| Plugin | What it does |
|---|---|
| [custom-gpt](custom-gpt/README.md) | Asks a language model on your own server (llama.cpp or anything else with an OpenAI-compatible API) about each message. Needs custom-remote-script |
| [custom-remote-script](custom-remote-script/README.md) | Finds HTML and SVG attachments that load a script from another host, send the reader to one or send a password to one, also if the address is hidden |
| [custom-asn](custom-asn/README.md) | Looks up the network and country of the sender in local files of MaxMind or IPinfo instead of DNS |

custom-asn and custom-gpt have been in use on a mail server since about August
2026. custom-remote-script is new, and so is a good part of custom-gpt, such as
the attachments it shows to the model: the tests below pass, but watch the log
and the symbols after installing them.

They need a current version of Rspamd. The files go to the folders of the same
name in `/etc/rspamd`, which package upgrades do not touch.

## Tests

They run with LuaJIT or Lua 5.3 and later, and stand-ins for the Rspamd modules:

    lua custom-gpt/test/gpt_custom_test.lua
    lua custom-remote-script/test/remote_script_test.lua
    lua custom-asn/test/lua_mmdb_test.lua
    lua custom-asn/test/asn_mmdb_test.lua

GitHub runs them for each change, with LuaJIT and Lua 5.4, and luacheck.

## License

Apache License 2.0, see [LICENSE.md](LICENSE.md). custom-gpt and custom-asn are
based on plugins of Rspamd.
