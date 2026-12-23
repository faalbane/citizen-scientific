# Running a hub

A hub is one process, one directory and one public address. A small virtual server is enough to start with.

## Setting up

```bash
pip install 'citizen-scientific[hub]'          # from a checkout: pip install '.[hub]'
csci hub init /srv/csci --name "Lattice folding at Example University"
csci hub serve /srv/csci
```

`init` creates the directory with the hub's key, `hub.pem`, and its settings, `hub.toml`, and allows your own key to submit
computations. To allow a colleague's: `csci id` on their computer, then `csci hub authorize /srv/csci KEY` on yours.

**Copy `hub.pem` to a safe place now.** It is the hub's identity. Volunteers remember it, and without it you have to start over.

## Going public

The hub listens on `127.0.0.1:8765`. Put a web server with TLS in front of it. With [Caddy](https://caddyserver.com):

```
hub.example.org {
	reverse_proxy 127.0.0.1:8765
}
```

Then tell the hub to believe what the proxy says about callers' addresses, in `hub.toml` (or with `--trusted-proxy 127.0.0.1` when
you create it):

```toml
trusted_proxies = ["127.0.0.1/32"]
```

Without this, every volunteer seems to come from the proxy's address, the hub takes them all for one household, and has to
check every result itself.

[`deploy/`](../deploy) has a systemd unit that keeps the hub running, and a Docker Compose file that does all of the above.

## The referee

The hub's own computer settles disagreements, audits results and runs certificate checkers, in the same sandbox as volunteers.
Tasks that are too big for it are refused when a graph is submitted. In `hub.toml`:

* `referee_cores`: under a quorum of 2, one core keeps up with the audits of about forty volunteer cores. With certificates, it is
  about twenty, because every task needs its checker and is computed only once. While most volunteers are new, it is about four;
* `referee_memory_bytes`, `max_fuel`: the largest task you accept. `init` chooses the memory to fit your computer. Each core needs
  about 200 MiB more than that. What does not fit into your computer's memory is refused, whatever you allow here;
* `audit_rate`: the share of established volunteers' results that is executed again;
* `idle_audits`: whether to use spare time for more. Turn it off if you pay by the processor second.

If `csci hub status` shows more and more audits waiting, the referee does not keep up. Then false results are found later, and
once a thousand random audits wait, each new one takes the place of another. Give the referee more cores, or let it catch up
when there is less to do.

A new hub has only newcomers, whose results all need checking. If you know some of your volunteers, speed things up with
`csci hub approve /srv/csci ID`. Results on which approved volunteers agree are accepted at once, even if they share a network.
So approve people, not computers: somebody whom you approve twice can answer for two.

## Watching it

`GET /healthz` answers 200 if results are being decided and 503 with the reason if not, also when the hub waits for you. Point
your monitoring at it. `csci hub status` and the dashboard show the rest.

Once the hub has overruled `max_overruled_per_day` volunteers in a day who had results accepted before, it stops overruling
such volunteers and says that it needs you. Those on one network count as one, unless you approved them. Everything on which
volunteers agree goes on. Look at `csci hub volunteers`: do those with rejected results share a kind of system? Then you have
probably found a bug that breaks reproducibility. Please report it, and do not proceed. If they look like one person with many
accounts, `csci hub trust-referee` tells the hub to carry on. Newcomers are still overruled and suspended meanwhile. If it was a
bug, reinstate them.

As long as nearly all of your volunteers are new, the hub does not stop by itself, because anybody can make up new volunteers.
`csci hub status` shows how many were overruled within a day, and on which kind of system.

`csci hub suspend` and `reinstate` override the hub's own judgement about a volunteer, and `csci hub cancel` stops a run, whoever
submitted it.

## Backups

```bash
csci hub backup /srv/csci /backups/csci-$(date +%F).tar
```

Do this every day. Copying the directory by hand while the hub runs is not enough, because the newest entries would be missing.

**Restoring an old backup is a last resort.** Every volunteer remembers the hub's log and refuses a hub whose log got shorter,
because that is what tampering looks like. The hub notices this itself and will not start on such a database, as long as the file
`checkpoint` survived. If newer data is lost for good, set up a new hub and submit your graphs again. Exported bundles of old
results stay valid.

## Disk space

Results stay for as long as the hub does. Rejected uploads are deleted after a day. When less than `min_free_bytes` are left, the
hub stops handing out work, which is easy to repair, instead of losing data, which is not.

The log stays as well. It gets two entries for every audited result. Once there are more than 33 million, runs can no longer be
exported, so start a new hub before that.

## Upgrading

A new version of csci can come with a new runtime id. The changelog says so. Then:

1. let running computations finish, or cancel them;
2. back up, upgrade and restart the hub;
3. tell volunteers to upgrade. Older harnesses are turned away with the version they need.

Results from before stay in the log and stay valid. `csci verify` needs the version that produced them to run them again.
