# frozen_string_literal: true

# Local drill kit for switching a watched service from an OS-native file
# listener back to polling as part of host security settings.
# Stdlib only; nothing here touches a real listener or production directory.
require_relative 'driver_switch/clock'
require_relative 'driver_switch/event_source'
require_relative 'driver_switch/batch'
require_relative 'driver_switch/ledger'
require_relative 'driver_switch/coverage'
require_relative 'driver_switch/adapters/base'
require_relative 'driver_switch/adapters/native'
require_relative 'driver_switch/adapters/polling'
require_relative 'driver_switch/scenario'
require_relative 'driver_switch/controller'
require_relative 'driver_switch/cli'
