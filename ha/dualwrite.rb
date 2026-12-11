# frozen_string_literal: true

# Coordination layer that lets Que-style jobs run across two independent
# PostgreSQL instances with safe dual-write, takeover and rollback.
#
# See ha/dualwrite/*.rb and ha/README.md.
require_relative 'dualwrite/identity'
require_relative 'dualwrite/schema'
require_relative 'dualwrite/node'
require_relative 'dualwrite/cluster'
require_relative 'dualwrite/producer'
require_relative 'dualwrite/terminal_sync'
require_relative 'dualwrite/worker'
require_relative 'dualwrite/status'

module Que
  module DualWrite
    VERSION = '0.1.0'
  end
end
