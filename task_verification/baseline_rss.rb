# frozen_string_literal: true
# Idle baseline child: load the same extension and settle GC before exit so
# the RSS runner can subtract interpreter+library baseline peak RSS.
require 'msgpack'
GC.start
GC.start
puts MessagePack::VERSION
