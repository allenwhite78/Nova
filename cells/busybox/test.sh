# A shell session on NOVA (ADR-0022): Ubuntu's BusyBox shell and tools, unmodified, in a
# cell with the `processes` capability. Prints only what's the same on every system.
T=${TMPDIR:-/tmp}
echo "shell: $( (echo hello; echo world) | tr a-z A-Z | paste -sd' ' )"
i=0; total=0
while [ $i -lt 10 ]; do i=$((i+1)); total=$((total+i*i)); done
echo "arithmetic: sum of squares 1..10 = $total"
mkdir -p "$T/work/sub" && cd "$T/work" && echo "cd: now in $(basename "$(pwd)")"
printf 'pear\napple\nfig\napple\nbanana\n' > fruit.txt
echo "sort | uniq -c:" $(sort fruit.txt | uniq -c | awk '{print $2"="$1}')
grep -n an fruit.txt | sed 's/^/  grep: /'
seq 1 2000 > sub/numbers
echo "wc: $(wc -l < sub/numbers) lines, sum $(awk '{s+=$1} END {print s}' sub/numbers)"
echo "a long pipeline: $(seq 1 100000 | grep 7 | wc -l) numbers with a 7 below 100001"
cat > script.sh <<'EOS'
echo "  a script in /tmp, run by sh: $# argument(s): $*"
EOS
sh script.sh one two
cp fruit.txt copy.txt && mv copy.txt sub/ && echo "ls sub: $(ls sub | tr '\n' ' ')"
rm sub/copy.txt && echo "after rm: $(ls sub | tr '\n' ' ')"
( exit 3 ); echo "subshell exit status: $?"
false || echo "|| works"; true && echo "&& works"
sleep 0.2 & wait $! && echo "background job + wait: ok"
x=$(echo "nested $(echo "command $(echo substitution)")"); echo "$x"
case "$T" in /*) echo "case: absolute path";; *) echo "case: relative";; esac
echo "md5: $(echo -n NOVA | md5sum | cut -c1-12)"
echo "head/tail: $(seq 1 10 | head -3 | tail -1)"
for f in *.txt; do echo "glob: $f"; done
echo "done."
