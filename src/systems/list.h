/* All systems that are supported. What belongs to one of them alone stands in its own file, and nothing else names it.
 *
 * To add one: copy the file of the system that is nearest to it, change each line, and add the copy here, beside its
 * family and behind the older ones. Leave out a BORDER where the rule tells nothing about this system. Then only the
 * manual is left (docs/grelvox.1), and data/sources.txt for packages with a new name such as php8.5. The compiler reads
 * these files (see rules.c) and the scripts too (see lab/systems.py). tests/releases.py looks for mistakes.
 *
 * NAME           the family, the number and the code name
 * RELEASED       the day of the release
 * UPDATES_UNTIL  the last day with free updates. Nothing uses it yet
 * REPAIRS        so many repairs the patch data must have at least: nine of ten that there are when this is written. The
 *                numbers here are from January 2027
 * REPAIRED       source, CVE, version: a repair that will never change, so the patch data must have it
 * BACKPORT       what a newer package has in its version that the distribution built for this release
 * OWN_SSH        how a package of SSH ends after the part that all packages of this release have, and how a whole one
 *                looks that names this release
 * OWN_MARK       what in a version says that the package was made for this release
 * GREETING       how a service names this release. What looks the same in another one does not belong here, except
 *                Postfix: see the next line
 * OWN_POSTFIX    whether no older release greets like its Postfix. Else its version has to show too
 * BORDER         rule, the last package with the old answer, the first one with the new answer: see marks and
 *                libraries in rules.c */
#include "ubuntu-22.04.h"
#include "ubuntu-24.04.h"
#include "ubuntu-26.04.h"
#include "debian-12.h"
#include "debian-13.h"
