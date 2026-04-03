#!/bin/sh
set -e

{
    echo "include /usr/local/etc/redis/redis.conf"
    echo "requirepass $REDIS_PASSWORD"
} > /tmp/sira-redis.conf

exec redis-server /tmp/sira-redis.conf
