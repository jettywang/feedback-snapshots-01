# frozen_string_literal: true

# Loads the REAL Sidekiq metric implementation from the repository and wires
# it to the drill's controlled clock + recording Redis double.
#
# Loading strategy:
#   1. If the real Sidekiq is already booted (e.g. the repository test suite,
#      where test/helper.rb loads it first), reuse it and just require the
#      real metric files.
#   2. Otherwise try `require "sidekiq"` (works in a full Bundle install).
#   3. In the offline drill sandbox the `redis-client` gem is unavailable, so
#      booting the whole gem raises LoadError. Fall back to the minimal
#      `shim/sidekiq.rb` namespace/lifecycle seam and load the repository's
#      real metric source files by absolute path. No metric logic is shimmed.

require "json"
require "logger"
require "time"
require "fileutils"
require "tmpdir"

MODULE_DIR = __dir__
DRILL_ROOT = File.expand_path("../..", MODULE_DIR)          # drills/metrics-window
SHIM_DIR = File.join(DRILL_ROOT, "shim")
REPO_ROOT = File.expand_path("../../../..", MODULE_DIR)     # repository root
LIB_DIR = File.join(REPO_ROOT, "lib")

$LOAD_PATH << LIB_DIR unless $LOAD_PATH.include?(LIB_DIR)

real_sidekiq_available = defined?(Sidekiq::Config) ? true : false

unless real_sidekiq_available
  begin
    require "sidekiq"
    real_sidekiq_available = defined?(Sidekiq::Config)
  rescue LoadError
    real_sidekiq_available = false
  end
end

if real_sidekiq_available
  require "sidekiq/component"
  require "sidekiq/middleware/modules"
  require "sidekiq/metrics/shared"
  require "sidekiq/metrics/tracking"
  require "sidekiq/metrics/query"
else
  $LOAD_PATH.unshift(SHIM_DIR)
  require "sidekiq" # resolves to drills/metrics-window/shim/sidekiq.rb
  require_relative File.join(LIB_DIR, "sidekiq", "component.rb")
  require_relative File.join(LIB_DIR, "sidekiq", "middleware", "modules.rb")
  require_relative File.join(LIB_DIR, "sidekiq", "metrics", "shared.rb")
  require_relative File.join(LIB_DIR, "sidekiq", "metrics", "tracking.rb")
  require_relative File.join(LIB_DIR, "sidekiq", "metrics", "query.rb")
end

require_relative "clock"
require_relative "recording_redis"
require_relative "scenario"
require_relative "markdown_report"

module MetricsDrill
  ROOT = DRILL_ROOT
  REPO_ROOT = REPO_ROOT
  ARTIFACT_ROOT = File.join(DRILL_ROOT, "artifacts")

  def self.root
    ROOT
  end
end
