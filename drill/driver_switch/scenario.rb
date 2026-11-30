# frozen_string_literal: true

module DriverSwitch
  # Preset, deterministic timeline for the local drill.
  #
  # Two watched directories so a fault on one can demonstrably leave the other
  # readable. Events are placed before, inside and after the native->polling
  # blind window so coverage can be proven step by step.
  module Scenario
    DIRECTORIES = %w[svc-a svc-b].freeze

    # mtime timeline (virtual seconds):
    #   t=1..4   healthy native listening on both directories
    #   t=5      switch decided; native driver stopped (blind window opens)
    #   t=6..8   polling sweeps; svc-a is faulted t=7..9 and keeps a gap
    #   t=10     svc-a fault cleared
    #   t=11..12 backfill sweeps close the gap and cover old batches
    def self.events
      [
        { time: 1, dir: 'svc-a', type: :modified, rel: 'config.yml' },
        { time: 2, dir: 'svc-b', type: :added, rel: 'routes.rb' },
        { time: 3, dir: 'svc-a', type: :added, rel: 'secrets.env' },
        { time: 4, dir: 'svc-b', type: :modified, rel: 'routes.rb' },
        # events inside the blind window
        { time: 6, dir: 'svc-a', type: :modified, rel: 'config.yml' },
        { time: 6, dir: 'svc-b', type: :added, rel: 'worker.rb' },
        { time: 8, dir: 'svc-a', type: :removed, rel: 'secrets.env' },
        # events after the fault window, used for backfill evidence
        { time: 11, dir: 'svc-a', type: :added, rel: 'policy.yml' },
        { time: 12, dir: 'svc-b', type: :modified, rel: 'worker.rb' }
      ]
    end

    # Planned full-tree inventory per directory (distinct files ever present).
    def self.inventory
      {
        'svc-a' => %w[config.yml secrets.env policy.yml].size,
        'svc-b' => %w[routes.rb worker.rb].size
      }
    end

    def self.switch_at
      5
    end

    def self.fault
      { dir: 'svc-a', from: 7, to: 9 }
    end

    def self.build
      source = EventSource.new(events, inventory)
      source.inject_fault(fault[:dir], from: fault[:from], to: fault[:to])
      source
    end
  end
end
