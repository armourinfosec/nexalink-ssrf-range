#!/bin/sh
# NexaLink internal cache (Redis 8.2). Writes the ACL file to tmpfs at start, then runs redis-server.
# default (no password, the realistic flaw the labs need): flags, quotas and cache keys only, no dangerous commands.
# sync and media start disabled; the validator sets their per-reset passwords with ACL SETUSER.
set -eu
umask 077
cat > /data/users.acl <<ACL
user default on nopass resetkeys ~nexalink.flags.* ~nexalink.quota.* ~nexalink.cache.* resetchannels -@all +@read +@write +@connection +@keyspace -@dangerous -@admin -@scripting -keys -scan
user sync off resetpass resetkeys ~nexalink.vault.*.export_key resetchannels -@all +@connection +get
user media off resetpass resetkeys ~nexalink.vault.*.media_key resetchannels -@all +@connection +get
user web on >${REDIS_WEB_PASSWORD} resetkeys %R~nexalink.flags.* %R~nexalink.quota.* resetchannels -@all +@read +@connection
user validator on >${REDIS_VALIDATOR_PASSWORD} ~* &* +@all
ACL
unset REDIS_WEB_PASSWORD REDIS_VALIDATOR_PASSWORD
exec redis-server /usr/local/etc/redis/redis.conf --bind "${CORP_NET}.60" "${APP_NET}.60" --aclfile /data/users.acl
