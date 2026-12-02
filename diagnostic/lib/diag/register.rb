# frozen_string_literal: true

require_relative "trace"

module Diag
  # Drives HOST-stage middleware registration through the genuine
  # `config.middleware` proxy API - the exact same entry point the
  # RequestStore Railtie initializer uses (`app.config.middleware.insert_after`).
  #
  # The only extra thing this helper does is tag the ledger with the logical
  # stage/generation of the host registration; the proxy tracer independently
  # records the real caller backtrace for objective provenance.
  module Register
    module_function

    def use(app, klass, stage:, generation: nil, label: nil)
      with_context(stage, generation, label) do
        app.config.middleware.use(klass)
      end
    end

    def insert_before(app, target, klass, stage:, generation: nil, label: nil)
      with_context(stage, generation, label) do
        app.config.middleware.insert_before(target, klass)
      end
    end

    def insert_after(app, target, klass, stage:, generation: nil, label: nil)
      with_context(stage, generation, label) do
        app.config.middleware.insert_after(target, klass)
      end
    end

    def with_context(stage, generation, label)
      previous = Diag::TRACE.registration_context
      Diag::TRACE.registration_context = { stage: stage, generation: generation, label: label }
      yield
    ensure
      Diag::TRACE.registration_context = previous
    end
  end
end
