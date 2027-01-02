# Why things are the way they are

For everybody who wants to change them. Each of these was a choice, and most were tried first. If a reason no longer holds, change the
decision, and this page with it.

## One property carries everything

**A task is a pure function.** The same kernel, arguments and inputs give the same bytes everywhere, so two different answers prove
that somebody is wrong, and anybody can find out who. Everything below protects that property or makes use of it.

## The runtime

* **WebAssembly, not containers or native programs.** It is the only common format that is both a sandbox and, with care, identical on
  every processor. The price is no GPU, and two to three times the running time of native C.
* **One exact version of wasmtime, named in every task.** Fuel is part of the result, and its costs did change between releases that
  otherwise behaved the same. Within a version, it does not depend on how much the compiler optimises.
* **NaNs are made canonical; threads and relaxed SIMD are off.** Those are the places where WebAssembly lets processors differ. Without
  the first, Intel and ARM write different bits for the same undefined number.
* **Our own WASI, in memory.** The one that comes with wasmtime shows the times, the numbers and the order of the volunteer's files,
  and starts threads. Ours has a virtual clock, repeatable random numbers and sorted directories.
* **Running out of native stack is no result.** How deep a program may recurse depends on the processor and the compiler. The same
  holds for time limits and missing memory. Only what every computer would see may be signed.
* **Calls to the host cost fuel.** The engine does not count them, and without a price a kernel could keep a computer busy for hours on
  almost none.
* **Large kernels are compiled in a process of their own.** The compiler's memory would otherwise still be counted when the kernel runs,
  and programs with one huge function, as Go makes them, failed at every limit.
* **An engine setting that sounds harmless can cost a lot.** External references are off because they doubled the memory that the engine
  reserves.
* **The second wall is a list of system calls, on macOS too.** Most profiles for Seatbelt deny everything and then allow files and
  services by their names. In the version of its language that they are written in, "everything" leaves out a quarter of all
  operations. A process could still read the environment of the harness, and the number of the computer. The newest version, with
  nothing but a list of calls, leaves nothing open.
* **Messages are not on that list.** On ARM Macs, making an engine takes one to the kernel. So the engine is made before the wall goes
  up, and for that, two numbers are read out of the kernel before. Whoever can send messages can also talk to every service that the
  process was connected to earlier, whatever the profile says.
* **A Mac limits address space, not memory.** Whatever was reserved before the limit can still be filled. Therefore the harness watches
  as well. The option of `taskpolicy` that promises a limit has no effect for ordinary users.

## Trust

* **A referee instead of a majority.** With tasks that have one right answer, a majority of liars is still wrong. So the hub never
  counts votes against each other: any disagreement is settled by running the task once more.
* **The hub's computer can be wrong too.** That is why it stops and asks its operator after it has overruled ten volunteers with a
  good record in a day. Newcomers do not count there, and one network counts once. Otherwise somebody could stop a hub with a handful of
  made-up volunteers.
* **Audits are drawn after the votes are in, and every one that is drawn waits its turn.** There used to be a limit to the queue. Its
  length is public, so everybody could see when lying had become safe.
* **Every task that is handed back counts, whatever the reason.** Each reason that did not count became the way to turn tasks down until
  the right one came along.
* **Newcomers are limited only when work is scarce.** Limits that always applied kept a class of twenty pupils, or the first volunteers
  of a new hub, waiting for hours. When there is not enough for everybody, those with a record come first.
* **Nobody can hold up a small hub.** An idle referee computes what somebody has done their part of and what still waits for long after
  it should be ready.
* **Accepting a result needs supporters who agree on the outcome, not on how they saw the log.** Volunteers see it at different moments.
* **Audits also find what nobody suspected.** If one hits, everything that the same volunteers ever vouched for is looked at again.

## Evidence

* **Canonical JSON without fractions.** There are too many ways to write the same number. Fractions belong into the files.
* **Every signature names what it is for**, so that one kind can never be passed off as another.
* **Signatures that libraries judge differently are refused.** Otherwise two honest verifiers would disagree about the same file.
* **The log has the format of web certificates and of other transparency logs**, so that existing tools can watch it.
* **Submissions are logged before the first task is handed out.** Whoever only publishes the attempts that worked is found out.
* **`csci verify` shares as little as possible with the hub**, and says "signed" where it has not repeated the work itself.

## The hub

* **One process, SQLite and a directory of files.** A laboratory should be able to run it on one computer and to back it up with one
  command. Every change of state is one transaction, so it can be killed at any moment.
* **The last checkpoint is kept outside the database as well.** A database that was restored from an old copy would otherwise make the
  hub contradict what it has signed.
* **Tasks are dealt at random out of a window**: 256 tasks for newcomers, 2,048 for those with a record. A wide window makes it harder
  for a ring to be dealt the same task; a narrow one finishes what has been started.
* **Long lists are worked off in portions.** One transaction that released 40,000 tasks at once made every volunteer wait.
* **The dashboard is plain JavaScript without a build step.** It shows only what the public interface says, so it cannot know more, or
  claim more, than everybody else can check.

## The harness

* **Memory and disk are set aside before a task starts**, for which the hub tells the size of every file with the lease. Tasks used to
  start together and then fail together when the disk was full.
* **Tasks wait in a line for memory.** Otherwise small ones kept coming in, and a large one never got its turn.
* **The harness distrusts the hub as much as the hub distrusts it.** Sizes, digests, limits and the history of the log are checked on
  this side as well.
* **The first contact with a hub is trusted, and every later one compared with it**, as with SSH. There is no authority to ask.

## How it is tested

* **Real signatures and real transactions, with a simulated clock.** The simulation of the hub replaces only the computing, because the
  mistakes it is looking for are in the rules and in the order of events.
* **Examples have answers that others have published**: the number of primes, the energy of the best fold, Onsager's solution, digits of
  pi. A bug that every honest computer repeats can only be found that way.
