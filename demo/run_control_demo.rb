# frozen_string_literal: true

# Deterministic demonstration of runtime include-list updates.
#
# A single FakeClock and in-memory queues park events between the two real
# checkpoints of the Listen pipeline:
#
#   checkpoint A (ingest)  : admit against the CURRENT rule generation and tag
#                            the event with that generation
#   [ pending queue ]      : events wait here while the operator changes rules
#   checkpoint B (dispatch): last gate before the public callback; this is where
#                            a normal switchover drains old batches and an
#                            emergency pause drops their callbacks
#
# Run with: ruby -Ilib demo/run_control_demo.rb

require 'listen/run_control'

module Listen
  module RunControl
    class Demo
      RB_RULE = /\.rb\z/.freeze
      MD_RULE = /\.md\z/.freeze

      def initialize(title)
        @title = title
        @clock = FakeClock.new(0)
        @published = []
        @controller = Controller.new([RB_RULE], clock: @clock) do |event|
          @published << event.label
        end
      end

      def run
        puts "\n#{bar}\n#{@title}\n#{bar}"
        scenario
        print_trail
        print_result
      end

      private

      def bar
        '=' * 72
      end

      def tick(seconds, note)
        @clock.advance(seconds)
        puts format("\nt=%-2d  %s", @clock.now, note)
      end

      def ingest(type, change, path)
        event = @controller.ingest(type, change, path)
        verdict = event.nil? ? 'REJECTED (does not match include list)' : "accepted -> #{event.batch_id}"
        puts "        A ingest  #{change}:#{path.ljust(14)} #{verdict}"
      end

      def update(rule, mode)
        gen = @controller.update_rules([rule], mode: mode)
        puts "        rule switch -> #{gen.id} only=#{gen.includes.inspect} mode=#{mode}"
      end

      def dispatch(note)
        labels = @controller.dispatch
        puts "        B dispatch (#{note}): published=#{labels.inspect}"
      end

      def pause_summary
        audit = @controller.audit
        pause = audit.entries.find { |entry| entry[:kind] == :emergency_pause }
        return unless pause

        puts "        emergency pause recorded affected batches: #{pause[:affected_batches].inspect}"
      end

      def resume
        @controller.resume
        puts '        resume: quarantined batches purged, processing under current rules'
      end

      def print_trail
        puts "\n  audit trail (fake-clock ordered):"
        @controller.audit.entries.each do |entry|
          puts format('    t=%-2d %-16s %s', entry[:at], entry[:kind], details(entry))
        end
      end

      def details(entry)
        case entry[:kind]
        when :ingest then entry[:event]
        when :reject then "#{entry[:event]} (#{entry[:reason]})"
        when :rule_switch then "#{entry[:from]} -> #{entry[:to]} [#{entry[:mode]}] parked=#{entry[:parked_batches].inspect}"
        when :emergency_pause then "affected=#{entry[:affected_batches].inspect}"
        when :resume then "purged=#{entry[:purged_events].inspect}"
        when :publish then entry[:event]
        when :drop then "#{entry[:event]} (#{entry[:reason]})"
        else entry.inspect
        end
      end

      def print_result
        puts "\n  PUBLIC CALLBACKS (in delivery order): #{@published.inspect}"
      end

      # Scenario 1: a normal switchover. Old batches keep their approval and
      # drain; new events are judged by the new generation.
      class NormalSwitch < Demo
        def scenario
          tick 1, 'checkpoint A: events admitted under generation g1 (only *.rb)'
          ingest(:file, :modified, 'app.rb')
          ingest(:file, :added, 'worker.rb')

          tick 2, 'an event that does not match the current include list'
          ingest(:file, :added, 'notes.md')

          tick 1, 'operator updates include list to *.md (NORMAL switchover)'
          update(MD_RULE, Controller::NORMAL)
          puts '        old batches stay approved and are allowed to drain'

          tick 1, 'checkpoint A now judges against g2 (only *.md)'
          ingest(:file, :added, 'README.md')
          ingest(:file, :modified, 'app.rb')

          tick 1, 'ordinary directory change is admitted by every generation'
          ingest(:dir, :modified, 'src')

          tick 1, 'checkpoint B: drain the parked queue to the public callback'
          dispatch('drain')
        end
      end

      # Scenario 2: an emergency pause while an old batch is parked. The public
      # callback for the quarantined batch is dropped at checkpoint B. After
      # resume, ordinary changes are delivered under the current rules.
      class EmergencyPause < Demo
        def scenario
          tick 1, 'checkpoint A: g1 (only *.rb) admits an old batch'
          ingest(:file, :modified, 'app.rb')
          ingest(:file, :added, 'worker.rb')

          tick 2, 'operator hits EMERGENCY PAUSE while the batch is parked'
          update(MD_RULE, Controller::EMERGENCY)
          pause_summary
          puts "        controller paused? #{@controller.paused?}"

          tick 1, 'new events still pass checkpoint A under current rules'
          ingest(:file, :added, 'README.md')
          ingest(:file, :modified, 'app.rb')
          ingest(:dir, :modified, 'src')

          tick 1, 'checkpoint B while paused: old batch DROPPED, others stay parked'
          dispatch('paused gate')

          tick 1, 'operator resumes; parked events deliver under current rules'
          resume
          ingest(:dir, :modified, 'config')
          ingest(:file, :added, 'CHANGELOG.md')
          dispatch('after resume')
        end
      end

      # Scenario 3: resume purges a still-parked quarantined batch (no dispatch
      # happened during the pause), proving the old batch can never leak.
      class ResumePurge < Demo
        def scenario
          tick 1, 'checkpoint A: g1 admits a batch, which stays parked'
          ingest(:file, :modified, 'app.rb')
          ingest(:file, :added, 'worker.rb')

          tick 2, 'EMERGENCY PAUSE with no dispatch in between'
          update(MD_RULE, Controller::EMERGENCY)
          pause_summary

          tick 1, 'resume purges the parked quarantined batch before anything publishes'
          resume

          tick 1, 'post-recovery events follow the current rules'
          ingest(:file, :added, 'README.md')
          ingest(:dir, :modified, 'src')
          dispatch('current rules only')
        end
      end
    end
  end
end

Listen::RunControl::Demo::NormalSwitch.new('TRACK 1 - normal switchover: approved old batch drains').run
Listen::RunControl::Demo::EmergencyPause.new('TRACK 2 - emergency pause: old batch callback dropped, then resume').run
Listen::RunControl::Demo::ResumePurge.new('TRACK 3 - resume purges a parked quarantined batch').run
puts
