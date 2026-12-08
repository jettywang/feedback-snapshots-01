require "redis_client"
url = "redis://#{ENV.fetch("LAB_OLD_HOST", "localhost")}:#{ENV.fetch("LAB_OLD_PORT", "6379")}/0"
puts RedisClient.new(url: url).call("ping")
