# frozen_string_literal: true

require_relative "config"
require_relative "schema"
require_relative "shard_writer"
require_relative "reconciler"
require_relative "dispatcher"

module DualWrite
  VERSION = "0.1.0"
end
