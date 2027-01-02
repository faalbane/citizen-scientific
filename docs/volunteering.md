# Volunteering

Your computer has time to spare, and somebody has a question that needs a lot of computing. `csci work` brings the two
together.

## Starting

You need Python 3.11 or newer. With [uv](https://docs.astral.sh/uv/), from a checkout of this repository:

```bash
uv run csci work https://hub.example.org
```

The first time, this creates a key pair for you, checks that your computer calculates correctly, and shows the hub's identity.
Then it fetches tasks until you stop it. Ctrl-C once finishes the current tasks. Ctrl-C twice stops at once and gives them back.
Ctrl-Z pauses everything until you type `fg`.

| Option | Default | |
|---|---|---|
| `--cores N` | half of them | tasks to run at the same time |
| `--memory SIZE` | a quarter of yours, at least 1 GiB | for all tasks together. Each needs 220 MiB more than its author allows it, or 650 MiB if it runs Python |
| `--disk SIZE` | 2 GiB | for the files of all running tasks, at most half of it, and those kept for later ones. If you run `csci work` for several hubs at once, for each of them |
| `--max-task-time TIME` | 6 hours | give a task back if it takes longer |
| `--name NAME` | a random one | shown on the hub's public pages |
| `--tasks N` | no limit | stop after that many |
| `--until-idle` | | stop when the hub has nothing left to do |

New volunteers get one or two tasks at a time. After a few accepted results that grows.

## Is it safe?

Tasks are programs written by people you do not know. csci treats them accordingly:

* They run in a sandbox without files, network, clock or any other access to your computer. All they can do is calculate.
* On Linux and macOS, the operating system enforces that a second time, in case the sandbox has a hole.
* They run at the lowest priority, so your own programs go first, and within the limits you set.

On Windows, the second barrier does not exist yet, and a task that is unusually expensive to compile can take more memory than you
allowed. `csci work` tells you and asks you to confirm with `--wasm-only`. Running it in Docker gives you the Linux protection.
The same happens on a macOS or Linux that is too old, and on a Mac when another program has put csci into a sandbox of its own.
`csci doctor` shows what protects you.

Containers and systemd services share the processor among themselves before the priority inside them counts. If csci runs in
one of its own, give that a low weight as well: `docker run --cpu-shares 2`, or `CPUWeight=idle` in the unit.

Only volunteer for projects whose people you find trustworthy. The sandbox protects your computer. It cannot tell you whether
your electricity serves a good purpose.

## What the hub learns

Your public key, the name you chose, your kind of system (such as `linux-x86_64`), how much memory you offer, and your IP address,
as with any web site. It stores only a scrambled form of the network part of the address, to avoid counting one household as two
independent volunteers.

Results are public forever, signed by your key. Nothing connects the key to you unless you tell people.

## What the harness watches for you

Hubs keep a public log of everything they accept. Your harness remembers how the log looked and checks that it only ever grows.
If a hub rewrites it, the harness stops, tells you, and keeps the proof.

It also remembers the hub's key. If somebody else answers under the hub's address, `csci work` will not start. If that happens while
it is running, it takes the answers for a network problem, reports that it is offline, and waits for the real hub.

## If something is wrong

* `csci doctor` checks your computer and says what is missing.
* *"Results were wrong"*: your computer returned results that nobody could reproduce. Overclocking and faulty memory are the usual
  reasons. Run `csci doctor` a few times, and ask the hub's operator to reinstate you.
* *"Paused, because tasks keep failing on this computer"*: mostly too little memory. Try `--cores 1`.
* `csci id` shows your public key and where the private one is. Keep a copy: it is your record with every hub.
