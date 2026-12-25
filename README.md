# Rspamd plugins

Two Lua plugins for [Rspamd](https://rspamd.com). They work without each other.

- **custom-gpt**: asks one model on a local LLM server (llama.cpp or anything
  else with an OpenAI-compatible API) about each message. It also shows the
  model the text and links of attached files. Based on the gpt plugin of Rspamd.
- **custom-remote-script**: adds symbols for HTML and SVG attachments that load
  a script from another host or send the reader to one, also if the address is
  hidden (base64, pieces, loops, AES with the key in the file). The addresses
  are passed on to the DNS lists (SURBL, URIBL...).

| Symbol | Default score |
|---|---|
| `ATTACHMENT_REMOTE_SCRIPT` | 5 |
| `ATTACHMENT_META_REFRESH` | 5 |
| `ATTACHMENT_SCRIPT_REDIRECT` | 3 |

The symbols of custom-gpt are described in its configuration file.

## Install

Copy the files of a plugin to the folders of the same name in `/etc/rspamd`:

    cp custom-*/plugins.d/*.lua /etc/rspamd/plugins.d/
    cp custom-*/modules.local.d/*.conf /etc/rspamd/modules.local.d/
    cp custom-gpt/local.d/url_redirector.conf /etc/rspamd/local.d/

Set `url` in `gpt_custom.conf` to your own LLM server, then:

    rspamadm configtest && systemctl restart rspamd

## Tests

They run with plain Lua 5.3 or later and stand-ins for the Rspamd modules:

    lua custom-gpt/test/gpt_custom_test.lua
    lua custom-remote-script/test/remote_script_test.lua

`follow_strings()`, `script_runner()` and what belongs to them are the same in
both plugins: change them in both.

## License

Apache License 2.0, see [LICENSE.md](LICENSE.md).
