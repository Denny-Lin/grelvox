# grelvox

**See from the outside which of your computers miss security updates.**

> **Nothing to use yet.** At the moment there is only a lab. It starts computers with old and new
> packages, looks at them from the network, and compares the answers with what is really installed. The
> results decide how the program will work.

The idea: ask every service on a computer a few questions, put the answers together, and check them
against the patch data of the Linux distribution. Each result names the service, the version, the CVE
with a link, and the version that fixes it. If the answer cannot be seen from the outside, it says so.

It will not try passwords, change anything or try to get past a block. Use it only on systems that you
own or are allowed to test.

## License

GPL 3.0, see [LICENSE](LICENSE).
