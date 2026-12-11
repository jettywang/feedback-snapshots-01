#!/usr/bin/env ruby
# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "dual_write"

DualWrite::Schema.drop_all!
DualWrite::Schema.create_all
puts "schema ready on old=#{DualWrite::Config::OLD_HOST} new=#{DualWrite::Config::NEW_HOST}"
