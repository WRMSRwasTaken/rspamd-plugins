# custom-gpt

Asks a language model on your own server about each message. The model returns
the probability that the message is unwanted, a category and a reason. Based on
the gpt plugin of Rspamd, for one model behind an OpenAI-compatible API
(llama.cpp, vLLM, LM Studio...).

Besides the mail text, the model sees:

- sender, connection, SPF/DKIM/DMARC results, important headers and links with
  their redirect targets
- what other Rspamd rules have found
- text and links of attached HTML, text, PDF, Office and SVG files
- remote scripts and hidden addresses in HTML and SVG files, found by
  [custom-remote-script](../custom-remote-script/README.md)

The contents of your mail are sent to the server in `url`, so run your own.

## Install

Needs [custom-remote-script](../custom-remote-script/README.md); without it, the
model does not see remote scripts and hidden addresses. Redis is needed for the
cache of verdicts, the history of recipients and a limit shared by all workers.

    cp custom-gpt/plugins.d/gpt_custom.lua /etc/rspamd/plugins.d/
    cp custom-gpt/modules.local.d/gpt_custom.conf /etc/rspamd/modules.local.d/
    cp custom-gpt/local.d/url_redirector.conf /etc/rspamd/local.d/

`url_redirector.conf` is optional: Rspamd then follows more shortened links per
message.

1. Set `url` in `gpt_custom.conf`.
2. Check the scores in `extra_symbols`: 30 points for phishing, scam and unwanted
   mail are enough to reject a message.
3. Turn off the gpt plugin of Rspamd: `enabled = false;` in
   `/etc/rspamd/local.d/gpt.conf`. Both use the same symbols.

Then:

    rspamadm configtest && systemctl restart rspamd

## Symbols

| Symbol | Score | Meaning |
|---|---|---|
| `GPT_SPAM` | 3 | Probability over 0.5. The score grows with the probability |
| `GPT_HAM` | -2 | Probability under 0.5. The score grows the lower it is |
| `GPT_FAIL` | 0 | No usable answer from the server |
| `GPT_BUSY` | 0 | No free slot, see `max_concurrency` |
| `GPT_PHISHING`, `GPT_SCAM`... | see `extra_symbols` | Category the model has chosen |

The first four scores can be changed in `/etc/rspamd/local.d/groups.conf`, group
`GPT`.

## Options

In `/etc/rspamd/modules.local.d/gpt_custom.conf`, section `gpt_custom`. "Default"
applies if an option is missing. "Shipped" is the value in the `gpt_custom.conf`
of this repository, if it is another one.

### Server and model

| Option | Default | Shipped | Description |
|---|---|---|---|
| `enabled` | `true` | | Turns the plugin on or off |
| `url` | `http://127.0.0.1:8080/v1/chat/completions` | an example | Address of the chat completions API |
| `api_key` | none | | Sent as a Bearer token |
| `model` | `local` | | Name of the model |
| `model_parameters` | `{}` | | Extra fields of the request, e.g. `temperature` |
| `type` | `openai` | | The only supported type |
| `timeout` | `10` | `300s` | Seconds to wait for the answer |
| `connect_timeout`, `ssl_timeout`, `write_timeout`, `read_timeout` | none | | Limits for the single steps of a request |
| `request_timeout` | none | `300` | Sent to the server as its own limit (95% of it) |
| `use_gzip` | `true` | | Compress requests |
| `json_schema` | `true` | | Ask for JSON of a fixed form. Turn it off if the server rejects `response_format` |
| `include_response_format` | `false` | | With `json_schema` off: ask for any JSON |
| `json` | `false` | | Not used, only accepted because the gpt plugin of Rspamd has it |

### Which mail is checked

| Option | Default | Shipped | Description |
|---|---|---|---|
| `allow_ham` | `false` | `true` | Also check mail with a negative score |
| `allow_passthrough` | `false` | `true` | Also check mail another module has already decided about |
| `reject_scan_max_score` | `false` | `33` | Also check mail that would be rejected, up to this score. `false`: never |
| `symbols_to_except` | see below | see below | Do not check mail with one of these symbols |
| `symbols_to_trigger` | none | | Only check mail that has all of these symbols |
| `condition` | none | | Lua code that decides instead of the five options above. Returns a `function(task)` |
| `min_words` | `10` | `0` | Words a text part needs to be used |
| `empty_body_text` | `<no text in mail body!>` | | Sent if there is no text. `false`: such mail is not checked |

The two lists of symbols have the form `SYMBOL = weight`. With a weight above 0,
the symbol must have at least this weight; `-1` stands for any weight.

- `symbols_to_except` by default: `BAYES_SPAM = 0.9`, and `WHITELIST_SPF`,
  `WHITELIST_DKIM`, `WHITELIST_DMARC`, `FUZZY_DENIED`, `REPLY` and `BOUNCE` with `-1`
- shipped: `TRUSTED_DOMAIN_VALIDATED` and `BOUNCE` with `-1`

### Prompt and answer

| Option | Default | Shipped | Description |
|---|---|---|---|
| `prompt` | a short one | a detailed one | Instructions for the model |
| `input_max_tokens` | `1000` | | Words of the mail text that are sent. If it is missing, `max_tokens` of `model_parameters` is used first |
| `reply_trim_mode` | `replies` | | Quoted text and signatures are cut off in replies. `always`: in all mail, `none`: never |
| `extra_symbols` | see below | see below | Symbols for the categories |
| `extra_symbols_gradient` | `false` | `true` | Multiply the scores of `extra_symbols` by the probability |
| `reason_header` | none | `X-GPT-Reason` | Header that gets the reason |
| `autolearn` | `false` | | Teach the verdicts to the Bayes filter |
| `context_augment` | none | | Lua code that adds text for the model. Returns a `function(task, content, callback)` |
| `reply_conversion` | none | | Lua code that reads the answer. Returns a `function(task, input)` |

An entry of `extra_symbols` looks like this. `gradient` and `group` are optional:

    GPT_SCAM = {
      score = 30.0,
      description = 'GPT detected scam content',
      category = 'scam',
      gradient = false,
    },

The model can only choose categories from this list, and `legitimate`. If you
change them, change the prompt as well.

| Symbol | Default score | Shipped score |
|---|---|---|
| `GPT_PHISHING` | 3 | 30 |
| `GPT_SCAM` | 3 | 30 |
| `GPT_MALWARE` | 3 | not used |
| `GPT_UNWANTED` | not used | 30 |
| `GPT_MARKETING` | 0 | 0 |
| `GPT_UNCERTAIN` | 0 | 0 |
| `GPT_TRANSACTIONAL`, `GPT_MAILLIST`, `GPT_NEWSLETTER` | not used | 0 |

### Load and failures

| Option | Default | Shipped | Description |
|---|---|---|---|
| `max_concurrency` | `1` | | Requests at the same time. `0`: no limit |
| `concurrency_key` | `gpt_custom_slots` | | Redis key for this limit |
| `busy_wait` | `30` | | Seconds a mail waits for its turn before it gets `GPT_BUSY` |
| `busy_retry_interval` | `2` | | Seconds between two tries |
| `busy_action` | `soft reject` | | Action for `GPT_BUSY`. `false`: only the symbol |
| `busy_message` | `Content check is busy, try again later` | | Message for this action |
| `fail_action` | `soft reject` | `false` | Action for `GPT_FAIL`. `false`: only the symbol |
| `fail_message` | `Content check is temporarily unavailable, try again later` | | Message for this action |
| `fail_on_bad_reply` | `true` | | An answer that cannot be read counts as a failure |

### Cache

Mail with the same content is only sent to the model once. Needs Redis.

| Option | Default | Shipped | Description |
|---|---|---|---|
| `cache_ttl` | `3600` | `86400` | Seconds a verdict is kept |
| `cache_prefix` | `rsllm` | | Start of the Redis keys |
| `cache_probes` | from the timeouts | | How often to look for a verdict that another process is waiting for |

### `metadata_context`

Data about the message.

| Option | Default | Description |
|---|---|---|
| `enabled` | `true` | Send it |
| `max_urls` | `20` | Links |
| `max_url_length` | `180` | Longer links are shortened |
| `max_parts` | `20` | Files and other parts that are not text |
| `max_filename_length` | `100` | Longer file names are shortened |
| `max_archive_files` | `30` | Names of files in archives |
| `max_emails` | `10` | Mail addresses from the text |

`findings` in this section: what other rules have found.

| Option | Default | Description |
|---|---|---|
| `enabled` | `true` | Send it |
| `min_score` | `0.5` | Symbols with at least this score |
| `max_findings` | `25` | Symbols |
| `max_options` | `5` | Options per symbol |
| `symbols` | built-in list | Lua patterns for symbols that are sent whatever their score |
| `exclude` | built-in list | Lua patterns for symbols that are never sent |

### `attachment_context`

Text and links of attached files. The search for hidden addresses has its own
options, see [custom-remote-script](../custom-remote-script/README.md).

| Option | Default | Description |
|---|---|---|
| `enabled` | `true` | Send it |
| `max_attachments` | `5` | Files |
| `max_text` | `500` | Characters of text per file |
| `max_urls` | `10` | Links per file |
| `max_url_length` | `180` | Longer links are shortened |
| `max_scan_bytes` | `524288` | Bytes of an HTML file that are searched for visible links |
| `max_remote_scripts` | `5` | Remote scripts per file |

### `context`

History of the recipient: recent senders and subjects, and how often the sender
has written before. Needs Redis.

| Option | Default | Shipped | Description |
|---|---|---|---|
| `enabled` | `false` | `true` | Keep and send it |
| `level` | `user` | | One history per `user`, `domain` or `esld` (main domain) |
| `min_messages` | `5` | | Messages needed before it is sent |
| `max_messages` | `40` | | Messages that are kept |
| `message_ttl` | `1209600` | | Seconds a message is kept (14 days) |
| `ttl` | `2592000` | | Seconds a history is kept without new mail (30 days) |
| `top_senders` | `5` | | Most frequent senders that are sent |
| `summary_max_chars` | `512` | | Characters kept of each message |
| `flagged_phrases` | `reset your password`, `click here to verify` | | Phrases that are noted |
| `last_labels_count` | `10` | | Recent verdicts that are kept |
| `key_prefix`, `key_suffix` | `user`, `mail_context` | | Parts of the Redis keys |
| `enable_map` | none | | With `enabled = false`: still send it if the value of `selector` is in `map`. `{ selector = "..."; map = "..."; type = "set"; }` |
| `enable_expression` | none | | With `enabled = false`: still send it if this expression of symbols matches |
| `disable_expression` | none | | Do not send it if this expression matches |

### `search_context`

Looks up the domains of links with a web search. This sends the domains to the
server in `search_url`, so it is off by default. With Redis, results are cached.

| Option | Default | Shipped | Description |
|---|---|---|---|
| `enabled` | `false` | | Turns it on |
| `search_url` | `https://leta.mullvad.net/search/__data.json` | | Address of the search, the same as in Rspamd |
| `search_engine` | `brave` | | Search engine it should use |
| `max_domains` | `3` | | Domains per message |
| `max_results_per_query` | `3` | | Results per domain |
| `timeout` | `5` | | Seconds to wait |
| `cache_ttl` | `3600` | `86400` | Seconds a result is kept |
| `cache_key_prefix` | `gpt_search` | | Start of the Redis keys |
| `enable_expression`, `disable_expression` | none | | As in `context` |

## Problems

`debug_modules = ["gpt_custom"];` in `/etc/rspamd/local.d/logging.inc` logs what
the plugin does. The verdicts are always in the log: `gpt verdict: score=...`.
