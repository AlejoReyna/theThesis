#!/bin/bash
# uso: idle.sh binario n segundos puerto_base
B=$1; N=$2; T=$3; P=$4; W=$(mktemp -d); pids=()
for i in $(seq 1 $N); do d=$W/r$i; "$B" init --output-dir $d --mode observe >/dev/null 2>&1
 sed -i '' "s/127.0.0.1:8788/127.0.0.1:$((P+2*i))/; s/127.0.0.1:8787/127.0.0.1:$((P+2*i+1))/" $d/daredevil.yaml
 (cd $d && exec "$B" run --config daredevil.yaml >log 2>&1) & pids+=($!); done
sleep $T
for p in "${pids[@]}"; do ps -o rss= -p $p | awk '{printf "%.2f MiB rss  ", $1/1024}'; vmmap --summary $p 2>/dev/null | awk -F: '/^Physical footprint:/{print "footprint" $2}'; done
kill "${pids[@]}"; wait 2>/dev/null; tail -2 $W/r1/log | cut -c1-200
