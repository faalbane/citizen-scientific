# Security

csci runs programs from strangers on volunteers' computers and tells scientists which results to believe. Bugs in either
half matter, and we want to hear about them.

## Reporting

Please use **Security → Report a vulnerability** on the project's GitHub page. Do not open a public issue. You will get an
answer within a week. Please allow 90 days for a fix before publishing details.

Only the latest release is supported.

## What counts

* A kernel that reads, writes or reaches anything outside its sandbox, or learns anything about the computer it runs on.
* A way to exhaust a volunteer's memory, disk or time beyond the limits they set.
* A hub that can make a harness do anything but run sandboxed tasks, or an impostor that a harness takes for its hub.
* A false result that `csci verify --replay all` accepts, or evidence that says more than was checked.
* A volunteer who gets false results accepted, honest volunteers suspended or a hub stuck, more cheaply than
  [the trust model](docs/trust-model.md) admits.
* Two computers that get different results for the same task. Even without an attacker, this is as serious as it gets here.

What the trust model lists as not covered is known, but better ideas are welcome as ordinary issues.
