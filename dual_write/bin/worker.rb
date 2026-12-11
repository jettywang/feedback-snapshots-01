#!/usr/bin/env ruby
# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "dual_write"
require_relative "../lib/worker"

sink = DualWrite::RecordingSink.new
puts "coordinator worker starting (ctrl-C to stop)"
DualWrite::Worker.new(sink: sink).run
puts "worker stopped; delivered=#{sink.received.size}"
