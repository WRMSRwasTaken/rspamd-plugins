# custom-asn

Looks up the network (ASN) and the country of the sender in local MaxMind DB
files (`.mmdb`) instead of DNS. It reads GeoLite2 of MaxMind and IPinfo Lite. It replaces the asn plugin of Rspamd and has the same
symbols and variables (`asn`, `ipnet`, `country`), so multimap, ratelimit,
reputation and others work as before.

`lua_mmdb.lua` is its reader for these files. It is written in Lua only and needs
no other library.

## Install

    mkdir -p /etc/rspamd/lua
    cp custom-asn/lua/lua_mmdb.lua /etc/rspamd/lua/
    cp custom-asn/plugins.d/asn_mmdb.lua /etc/rspamd/plugins.d/
    cp custom-asn/modules.local.d/asn_mmdb.conf /etc/rspamd/modules.local.d/

1. Get `GeoLite2-ASN.mmdb` and `GeoLite2-Country.mmdb` from MaxMind (free
   account), e.g. with `geoipupdate`, or see [IPinfo Lite](#ipinfo-lite). The user
   of Rspamd must be able to read the files.
2. Turn off the asn plugin of Rspamd: `enabled = false;` in
   `/etc/rspamd/local.d/asn.conf`.

Then:

    rspamadm configtest && systemctl restart rspamd

If the files are replaced later, Rspamd loads the new ones by itself.

## IPinfo Lite

[IPinfo Lite](https://ipinfo.io/lite) (free account) has the network and the
country in one file. Set both options to it, it is loaded only once:

    asn_mmdb {
      asn = "/usr/share/GeoIP/ipinfo_lite.mmdb";
      country = "/usr/share/GeoIP/ipinfo_lite.mmdb";
    }

To update it, download to another name first, so that Rspamd never sees half a
file:

    cd /usr/share/GeoIP
    curl -fsSL "https://ipinfo.io/data/ipinfo_lite.mmdb?token=$TOKEN" -o ipinfo_lite.tmp
    mv ipinfo_lite.tmp ipinfo_lite.mmdb

Differences to GeoLite2:

- The country is where the address is used, not where its block is registered.
  `country_field` has no effect.
- The networks (`ipnet`) can be smaller. Reputation per network then counts them
  one by one.

## Symbols

All have the score 0.

| Symbol | Meaning |
|---|---|
| `ASN` | What was found, e.g. `ASN [asn:64496, ipnet:192.0.2.0/24, country:DE]` |
| `ASN_FAIL` | No database is loaded |
| `ASN_CHECK` | The lookup itself |

## Options

In `/etc/rspamd/modules.local.d/asn_mmdb.conf`, section `asn_mmdb`. "Shipped" is
the value in the `asn_mmdb.conf` of this repository, if it is another one.

| Option | Default | Shipped | Description |
|---|---|---|---|
| `enabled` | `true` | | Turns the plugin on or off |
| `asn` | none | `/usr/share/GeoIP/GeoLite2-ASN.mmdb` | File for the network |
| `country` | none | `/usr/share/GeoIP/GeoLite2-Country.mmdb` | File for the country |
| `country_field` | `registered_country` | | `registered_country`: where the address block is registered, as with DNS. `country`: where the address is used. The other one is used if the first is missing. Only for MaxMind |
| `symbol` | `ASN` | | Name of the symbol. The one for failures is this name and `_FAIL`. `false`: only set the variables |
| `check_local` | `false` | | Also look up addresses of local networks. If it is missing, `check_local` in the `options` of Rspamd applies |

At least one of `asn` and `country` is needed.
