#!/usr/bin/env ruby
# frozen_string_literal: true

# Forensic correlation demonstration.
# Runs two real controller processings whose compact Lograge lines are byte
# identical, then uses the correlation evidence to show that the data feeding
# each line came from different notification sources. A third notification is
# emitted outside any request and is reported as unconfirmed rather than being
# claimed by either processing.
#
# Run with the project's normal bundle (`bundle exec ruby tools/...`). A small
# shim is loaded only when action_pack/request_store are unavailable, so the
# demo also runs in environments without the full Rails dependency set.

require 'stringio'
require 'logger'
require 'json'
require 'securerandom'

module DemoShim
  def self.load_if_needed
    require 'action_pack'
    require 'request_store'
  rescue LoadError
    directory = File.expand_path('forensic_demo_shim', __dir__)
    $LOAD_PATH.unshift(directory)
    require 'action_pack'
    require 'request_store'
    warn '[demo] action_pack/request_store unavailable; loaded local shim from ' \
         'tools/forensic_demo_shim (demo-only, not part of the gem).'
  end
end
DemoShim.load_if_needed

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'lograge'
require 'active_support/notifications'

# A Lograge subscriber standing in for Lograge::LogSubscribers::ActionController.
class ApprovalSubscriber < Lograge::LogSubscribers::Base
  private

  def initial_data(payload)
    {
      method: payload[:method],
      path: payload[:path],
      controller: 'ApprovalsController',
      action: payload[:action]
    }
  end

  # Fixed runtimes keep the two compact summaries byte identical while the
  # notification sources behind them differ.
  def extract_runtimes(_event, _payload)
    { duration: 12.34, view: 5.0, db: 2.0 }
  end
end

class ForensicDemo
  def initialize
    @log_io = StringIO.new
    @evidence = []
    setup_lograge
    @subscriber = ApprovalSubscriber.new
    @id_counter = 0
  end

  def run
    emit_free_floating_notification
    request_one
    request_two
    print_report
  end

  private

  def setup_lograge
    Lograge.logger = Logger.new(@log_io).tap do |logger|
      logger.formatter = ->(_, _, _, message) { "#{message}\n" }
    end
    Lograge.formatter = Lograge::Formatters::KeyValue.new
    Lograge.ignore_nothing
    Lograge::Correlation.configure(
      enabled: true,
      id_generator: -> { "cid-#{next_id}" },
      sink: ->(record) { @evidence << record }
    )
  end

  def next_id
    @id_counter += 1
    format('%04d', @id_counter)
  end

  # A notification with no surrounding request boundary. It cannot be proven to
  # belong to either processing, so it must stay unconfirmed.
  def emit_free_floating_notification
    ActiveSupport::Notifications.instrument('sql.active_record', sql: 'SELECT 1') { }
  end

  # Request A: the decision is recorded through an Active Record write and an
  # Action View render.
  def request_one
    ActiveSupport::Notifications.instrument('start_processing.action_controller', controller: 'ApprovalsController') do
      ActiveSupport::Notifications.instrument('sql.active_record', sql: 'UPDATE approvals SET state') do
        ActiveSupport::Notifications.instrument('render_template.action_view', identifier: 'show') { }
      end
      process('approve')
    end
  end

  # Request B: the same outward outcome, but delivered through an Action Cable
  # broadcast and a mailer instead of a render and a single SQL write.
  def request_two
    ActiveSupport::Notifications.instrument('start_processing.action_controller', controller: 'ApprovalsController') do
      ActiveSupport::Notifications.instrument('broadcast.action_cable', channel: 'ApprovalsChannel') do
        ActiveSupport::Notifications.instrument('deliver.action_mailer', mailer: 'ApprovalMailer') { }
      end
      process('approve')
    end
  end

  def process(action)
    event = ActiveSupport::Notifications::Event.new(
      'process_action.action_controller',
      Time.now, Time.now, 1,
      method: 'POST', path: '/approvals', action: action, status: 200
    )
    @subscriber.send(:process_main_event, event)
  end

  def print_report
    lines = @log_io.string.lines.map(&:chomp)
    puts '== Compact Lograge lines (single line per processing) =='
    lines.each { |line| puts line }
    puts
    summaries = lines.map { |line| line.sub(/ correlation_id=\S+/, '') }
    puts "Identical summaries (ignoring correlation_id)? #{summaries.uniq.size == 1 && summaries.size == 2}"
    puts
    print_evidence
    print_verdict(lines)
  end

  def print_evidence
    puts '== Correlation evidence (category and source only) =='
    @evidence.each do |record|
      puts JSON.generate(record)
    end
    puts
  end

  def print_verdict(lines)
    confirmed = @evidence.select { |record| record[:confirmed] }
    grouped = confirmed.group_by { |record| record[:correlation_id] }
    unconfirmed = @evidence.reject { |record| record[:confirmed] }

    puts '== Verdict =='
    grouped.each do |cid, records|
      line = lines.find { |entry| entry.include?("correlation_id=#{cid}") }
      sources = records.map { |record| "#{record[:category]}.#{record[:source]}" }
      puts "#{cid}: #{sources.join(' -> ')}"
      puts "  proves line: #{line}"
    end
    puts
    puts "Unconfirmed notifications (claimed by no request): #{unconfirmed.size}"
    unconfirmed.each do |record|
      puts "  #{record[:category]}.#{record[:source]} correlation_id=#{record[:correlation_id].inspect}"
    end

    distinct_sources = grouped.transform_values do |records|
      records.map { |record| record[:source] }.uniq.sort
    end
    puts
    if distinct_sources.values.uniq.size > 1
      puts 'The identical summaries are backed by different confirmed sources:'
      distinct_sources.each { |cid, sources| puts "  #{cid}: #{sources.join(', ')}" }
    end
  end
end

ForensicDemo.new.run
Lograge::Correlation.reset!
