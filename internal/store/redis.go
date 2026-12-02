package store

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

type RedisPresence interface {
	Touch(context.Context, string, string, time.Duration) error
	Count() int
	Close() error
}
type redisPresence struct {
	client *redis.Client
	ctx    context.Context
}

func NewRedisPresence(ctx context.Context, url string) (RedisPresence, error) {
	opt, e := redis.ParseURL(url)
	if e != nil {
		return nil, e
	}
	c := redis.NewClient(opt)
	if e = c.Ping(ctx).Err(); e != nil {
		_ = c.Close()
		return nil, e
	}
	return &redisPresence{client: c, ctx: ctx}, nil
}
func (r *redisPresence) Touch(ctx context.Context, userID, deviceID string, ttl time.Duration) error {
	key := "lanmesh:online-users"
	member := userID + ":" + deviceID
	deadline := time.Now().Add(ttl).Unix()
	pipe := r.client.Pipeline()
	pipe.ZAdd(ctx, key, redis.Z{Score: float64(deadline), Member: member})
	pipe.Expire(ctx, key, ttl*2)
	_, e := pipe.Exec(ctx)
	return e
}
func (r *redisPresence) Count() int {
	key := "lanmesh:online-users"
	if e := r.client.ZRemRangeByScore(r.ctx, key, "-inf", strconv.FormatInt(time.Now().Unix(), 10)).Err(); e != nil {
		return 0
	}
	n, e := r.client.ZCard(r.ctx, key).Result()
	if e != nil {
		return 0
	}
	return int(n)
}
func (r *redisPresence) Close() error { return r.client.Close() }
