# WaspVM (Wasp Lisp Virtual Machine)

## What is Wasp Lisp?

Wasp Lisp is a member of the Lisp-1 family, borrowing principles from R5RS Scheme, Python and Erlang. It is a pragmatic language, designed to provide developers with tools to rapidly build network applications that require sophisticated logic and quick turnarounds between prototype and production.

Wasp Lisp provides the following features inherited from Mosquito Lisp:

- Compact implementation
- Cooperative lightweight threads
- Unique, efficient I/O model

Beyond the functionality provided by Mosquito Lisp, Wasp Lisp provides the ability to extend Wasp Lisp with modules written in ANSI C and refinement of many of Mosquito's features based on feedback by the Lisp community.

While Wasp is derived from MOSVM and Mosquito Lisp, it is not a product of Ephemeral Security, LLC; all comments made here are the responsibility of Scott W. Dunlop.

## What is This Package?

This Wasp Lisp source code package consists of the source code for four key components of the Wasp Lisp environment:

- **WaspDoc** — the Wasp documentation tool which provides a way to view and update documentation associated with Wasp Lisp.
- **WaspVM** — a compact interpreter written in ANSI C for programs written in Wasp Lisp.
- **WaspC** — the compiler for Wasp Lisp programs, written in Wasp Lisp itself.
- **Wasp** — the Wasp interactive environment which provides interactive programming and troubleshooting for Wasp Lisp programmers.

The particular version of Wasp Lisp containing this repository is called "Wasp Rewind".

## Documentation (Recovered from Classic Google Sites)

- [Building and Installing Wasp Lisp Under Unix](docs/building-unix.md) — Information on building and installing Wasp Lisp under Linux and other Unix-likes (tested under Linux and Cygwin).
- [Installing and Running Wasp Lisp Under Windows](docs/installing-windows.md) — How to run Wasp Lisp under Windows 2000, XP, and probably Vista.
- [Building Wasp Lisp Under MinGW for Windows](docs/building-mingw.md) — How to install MinGW and MSYS, and how to compile Wasp Lisp with it.
- [Drag Racing Against THTTPD Using Siege](docs/dragracing-thttpd.md) — Informal 2008 benchmark comparing WaspIO's HTTP server against `thttpd` using Siege.
- [Building Wasp Lisp and MOSREF for Android](https://bluishcoder.co.nz/2013/05/09/building-wasp-lisp-and-mosref-for-android.html) — How to build Wasp stubs for Android; cross-platform and remote access for mobile devices (by Chris Double).

## Historical Notes & References

- **Wasp Lisp Developments Blog**: <http://waspvm.blogspot.com/>
- **MOSREF 2.0 Beta 3 Documentation**: Historically linked for reference (outdated for Wasp, and Wasp's documentation is not derived from it due to unclear licensing).
- **HITB 2006 — Wes Brown on MOSREF**: Public demonstration of MOSREF before Ephemeral Security disappeared.
- **Black Hat and White Hat Hacking with Lisp** — Bill Clementson's 2006 synopsis of Ephemeral Security's MOSREF project (`bc.tech.coop/blog/061119.html`).
- **MOSREF: A Boon or Bane???** — CS Shyam Sundar's August 2006 post on the incipient MOSREF 2.0 talks (`csshyamsundar.wordpress.com/2006/08/15/mosref-a-boon-or-bane/`).

## Who is the Wasp Team?

Original designer of WaspVM and MOSVM: Scott W. Dunlop `<swdunlop@gmail.com>`.

## Thanks

Thank you, foremost, to Wes Brown for his funding of the Mosquito project. I would never have had the time for all this without it. Also, my eternal appreciation to the GNU project, as their toolchain has so thoroughly spoiled me that I refuse to deal with any other.

MOSREF relies on the cryptographic work of a lot of researchers beyond myself; without their efforts, I would have wasted a tremendous amount of time reinventing the wheel: D. J. Bernstein for his analysis of the 25519 Elliptic Curve, and Matthijs van Duin, for translating D. J. Bernstein's work into ANSI C for use by mere mortals like myself.

Also, any public notice of Wasp Lisp is largely due to Bill Clementson, whose continued interest and occasional notice has kept the project in the public eye for years.

Years after development stopped on WaspVM and I moved on to other projects, Chris Double (`@doublec`) has kept coming up with neat fixes and ports, such as an Android stub.
