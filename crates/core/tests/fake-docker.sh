#!/bin/sh
# Stands in for the Docker CLI in the SSH test. $FAKE is the folder of the test server.
echo "$PWD> $*" >> "$FAKE/calls"
W="$FAKE/vps"
web='{"Name":"/web","State":{"Running":true,"StartedAt":"'$(date +%s%N)'"},"Config":{"Image":"nginx","Env":[],"Labels":{"com.docker.compose.project":"shop","com.docker.compose.project.working_dir":"'$W'/stack","com.docker.compose.project.config_files":"'$W'/stack/compose.yml"}},"HostConfig":{},"Mounts":[],"NetworkSettings":{"Networks":{"shop":{"IPAddress":"172.18.0.2","IPAMConfig":null}}}}'
db='{"Name":"/db","State":{"Running":true},"Config":{"Image":"postgres:16","Env":["POSTGRES_PASSWORD=p'"'"'w","PG_MAJOR=16"],"Labels":{"com.docker.compose.project.working_dir":"/data/compose/9","com.docker.compose.project.config_files":"/data/compose/9/docker-compose.yml"}},"HostConfig":{},"Mounts":[],"NetworkSettings":{"Networks":{}}}'
case "$*" in
  *"--filter"*) echo web ;;
  "ps --all --quiet") echo web; echo db ;;
  "ps --all --no-trunc --format {{json .}}") echo '{"Names":"web","State":"running"}' ;;
  "inspect web") echo "[$web]" ;;
  "inspect web db") echo "[$web,$db]" ;;
  "network ls --quiet") echo n1 ;;
  "network inspect n1") echo '[{"Name":"shop","Driver":"bridge","Created":"now"}]' ;;
  "volume ls --quiet") ;;
  "logs --timestamps --tail 2 --since 6h web")
    printf '2026-01-02T10:00:02.000000002Z \033[31mfailed\033[0m: a b\n' >&2
    printf '2026-01-02T10:00:01.000000001Z started\r\n' ;;
  "logs --timestamps --tail 500 web") ;;
  "logs "*) echo "Error response from daemon: No such container" >&2; exit 1 ;;
  "restart web"|"restart proxy") echo ok ;;
  "ps --format {{.Names}} {{.Image}} {{.Command}}") echo 'web node:22 "node server.js"'; echo 'proxy nginx:1.27 "/docker-entrypoint.sh"' ;;
  "exec -i proxy sh -c "*) shift 3; exec "$@" ;;
  "system prune --all --force") echo "Total reclaimed space: 1.2GB" ;;
  "restart "*) echo "Error response from daemon: No such container" >&2; exit 1 ;;
  "exec -i db sh -c "*) shift 3; PATH="$PG_BIN:$PATH" exec "$@" ;;
  "inspect db") echo "[$db]" ;;
  "compose "*) echo done ;;
  *) echo "unexpected: $*" >&2; exit 64 ;;
esac
