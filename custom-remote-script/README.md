# custom-remote-script

Finds attached HTML and SVG files that load a script from another host, that send
the reader to one, or that ask for a password and send it to one. Phishing pages are often sent this way, as a fake invoice
or document. The plugin asks no server and runs for each message.

Addresses are also found if the file hides them:

- in base64 data, also if it is encoded several times
- put together from pieces, character codes, lists or text written backwards
- worked out by loops and functions
- encrypted with AES, if the key is in the file

The addresses are added to the links of the message, so SURBL, URIBL and other
lists check them too. [custom-gpt](../custom-gpt/README.md) shows them to its
model.

## Install

    cp custom-remote-script/plugins.d/remote_script.lua /etc/rspamd/plugins.d/
    cp custom-remote-script/modules.local.d/remote_script.conf /etc/rspamd/modules.local.d/

Then:

    rspamadm configtest && systemctl restart rspamd

## Symbols

| Symbol | Score | Meaning |
|---|---|---|
| `ATTACHMENT_REMOTE_SCRIPT` | 5 | The file loads a script from another host |
| `ATTACHMENT_META_REFRESH` | 5 | A hidden or oddly written meta refresh leads to another host |
| `ATTACHMENT_SCRIPT_REDIRECT` | 3 | A script opens a page of another host, clicks a link to it or sends a form to it |
| `ATTACHMENT_LOGIN_FORM` | 5 | The file asks for a password and sends data to another host, or sends data to a Telegram or Discord bot |
| `REMOTE_SCRIPT_CHECK` | none | The search itself |

The symbols list the hosts, e.g. `ATTACHMENT_REMOTE_SCRIPT [host.example]`.

- `embedded` stands for a script whose address Rspamd does not tell, e.g. in an
  SVG inside another SVG.
- `{name}` in a host is a part that only the script knows.
- The usual meta refresh in an HTML file is left out, because Rspamd has the
  symbol `HTML_META_REFRESH_URL` for it.
- Some services for encrypted mail send HTML files that ask for a password as
  well. If you get such mail, put their hosts into `ignore_hosts`.

## Options

In `/etc/rspamd/modules.local.d/remote_script.conf`, section `remote_script`. The
values in the `remote_script.conf` of this repository are the defaults.

| Option | Default | Description |
|---|---|---|
| `enabled` | `true` | Turns the plugin on or off |
| `add_symbols` | `true` | `false`: no symbols, only search for custom-gpt |
| `inject_urls` | `true` | Add the addresses to the links of the message, for SURBL, URIBL... Also works with `add_symbols = false` |
| `max_urls` | `20` | Addresses added per message |
| `ignore_hosts` | none | Hosts that are not reported and not added to the links: a list, or a map with one host per line |
| `max_hosts` | `10` | Hosts listed per symbol |
| `max_scan_bytes` | `1048576` | Bytes of attachments searched per message |
| `max_base64_blobs` | `10` | Pieces of base64 data decoded per message |
| `symbol` | `ATTACHMENT_REMOTE_SCRIPT` | Name of the symbol for remote scripts |
| `score` | `5.0` | Its score |
| `redirect_symbol` | `ATTACHMENT_META_REFRESH` | Name of the symbol for meta refresh |
| `redirect_score` | `5.0` | Its score |
| `script_redirect_symbol` | `ATTACHMENT_SCRIPT_REDIRECT` | Name of the symbol for scripts that open a page |
| `script_redirect_score` | `3.0` | Its score |
| `login_symbol` | `ATTACHMENT_LOGIN_FORM` | Name of the symbol for login pages |
| `login_score` | `5.0` | Its score |

Do not put hosts into `ignore_hosts` where anybody can publish files, such as
`cdn.jsdelivr.net` or `unpkg.com`: phishing pages use them too.

### `detect`

Each part of the search can be turned off. What is off is neither reported by the
symbols nor passed on to custom-gpt. All are `true` by default:

    remote_script {
      detect {
        aes = false;
      }
    }

What to look for:

| Option | Default | Finds |
|---|---|---|
| `remote_scripts` | `true` | `<script src="https://...">` |
| `meta_refresh` | `true` | `<meta http-equiv="refresh" content="0; url=...">` |
| `script_redirects` | `true` | `location = "https://..."`, `window.open("https://...", "_self")` |
| `clicked_links` | `true` | Links that a script clicks: `link.click()` |
| `submitted_forms` | `true` | Forms that a script submits: `form.submit()` |
| `login_forms` | `true` | A password field, and a form, `fetch()`, `XMLHttpRequest`, `$.ajax()` or similar that sends data to another host |

`script_redirects`, `clicked_links` and `submitted_forms` share the symbol `ATTACHMENT_SCRIPT_REDIRECT`.

Ways to hide an address:

| Option | Default | Finds |
|---|---|---|
| `base64` | `true` | `atob("...")`, `data:text/html;base64,...` |
| `pieces` | `true` | `"https://" + "host.example"`, `+=`, `concat()`, `join()` and `${name}` |
| `char_codes` | `true` | `"\x68\x74"`, `String.fromCharCode(104, 116)`, `unescape("%68")` |
| `list_items` | `true` | `list = ["https://..."]; location = list[0]` |
| `reversed` | `true` | `split("").reverse().join("")` |
| `loops` | `true` | What loops and functions of the script work out. They can also put pieces and character codes together, whatever is set above |
| `aes` | `true` | AES with the key in the file (CryptoJS, `crypto.subtle`). Needs `loops` |

## Limits

The plugin reads scripts, it does not run them as a browser does. It cannot find
addresses that a script gets from a server, or that need a key which is not in
the file.
