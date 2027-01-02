#!/bin/bash
# Puts new patch data into the release "data", where "grelvox --update" gets it.
#   bash data/publish.sh repair            only finish what an earlier run left half done
#   bash data/publish.sh FILE NOTES.md     put FILE there
# At each moment the release holds at least one complete file, also if this breaks off anywhere. For the blink in which
# the new file takes the place of the old one nobody gets one; "grelvox --update" then says so and keeps what it has.
set -u
name=patches.json.gz next=patches-new.json.gz

release() { # the files of the release that everybody sees, as "id name"; 4 if there is no such release
	local out
	if out=$(gh api "repos/$GH_REPO/releases/tags/data" --jq '.assets[] | select(.state == "uploaded") | "\(.id) \(.name)"' 2>&1); then
		echo "$out"
	elif [[ $out == *"HTTP 404"* ]]; then
		return 4
	else
		echo "$out" >&2
		return 1
	fi
}

id() { awk -v name="$1" '$2 == name { print $1 }' <<< "$files"; }
call() { gh api -X "$1" "repos/$GH_REPO/releases/$2" "${@:3}" --silent; }
rename() { call PATCH "assets/$1" -f name="$2"; }

repair() {
	files=$(release) || return
	if [ -z "$(id $name)" ] && [ -n "$(id $next)" ]; then
		echo "An earlier run broke off: $next becomes $name"
		rename "$(id $next)" $name && files=$(release)
	fi
}

create() {
	local draft
	for draft in $(gh api "repos/$GH_REPO/releases?per_page=100" --jq '.[] | select(.draft and .tag_name == "data") | .id'); do
		echo "An earlier run broke off: its draft goes"
		call DELETE "$draft" || return
	done
	gh release create data "$1" --latest=false --title "Patch data" --notes-file "$2"
}

replace() {
	local code=0 old new
	repair || code=$?
	[ $code != 4 ] || { create "$1" "$2"; return; }
	[ $code = 0 ] || return
	old=$(id $name)
	# "--clobber" deletes a file with the same name first. Under its own name that would be the one that people get.
	gh release upload data "$1" --clobber && files=$(release) && new=$(id $next) && [ -n "$new" ] || return 1
	[ -z "$old" ] || call DELETE "assets/$old" || return
	rename "$new" $name || return
	gh release edit data --latest=false --notes-file "$2" > /dev/null || echo "The text of the release is still the old one"
}

if [ "$1" = repair ]; then
	repair
	code=$?
	[ $code != 4 ] || echo "There is no release yet"
	[ $code = 0 ] || [ $code = 4 ]
	exit
fi
folder=$(mktemp -d)
for wait in 10 60 0; do
	cp "$1" "$folder/$name" && cp "$1" "$folder/$next" || exit
	file=$folder/$next
	release > /dev/null
	[ $? != 4 ] || file=$folder/$name
	if replace "$file" "$2"; then
		echo "The new file is in its place"
		exit 0
	fi
	sleep "$wait"
done
echo "WRONG: the new file is not in its place"
exit 1
