/* What belongs to Ubuntu 26.04 alone. list.h says what each line means. */
SYSTEM(
	NAME("Ubuntu", "26.04", "resolute")
	RELEASED("2026-04-23")
	UPDATES_UNTIL("2031-05-29")
	REPAIRS(1000)
	BACKPORT("~bpo26.04")
	OWN_SSH("\\A(?!.*(?:1[4-9]|2\\d)\\.(?:04|10)(?!\\d))(?:\\.\\d+)*", "\\A[^-]+-\\d+(?:ubuntu\\d+(?:\\.\\d+)?\\.26\\.04|(?:ubuntu[\\d.]+)?~bpo26\\.04)(?:\\.\\d+)*")
	OWN_MARK("(?:[.~+_]|[-~+](?:ubuntu|ubu|u)|bpo|ppa|local)26\\.?04(?!\\d)|(?<![a-z])resolute")
	GREETING("Postfix \\(Ubuntu\\)|Apache/[\\d.]+ \\(Ubuntu\\)|nginx/[\\d.]+ \\(Ubuntu\\)")
	OWN_POSTFIX(false)
)
