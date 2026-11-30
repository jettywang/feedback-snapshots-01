# frozen_string_literal: true

# Local drill: one of two monitored config subtrees becomes temporarily
# unreadable, then recovers. Uses the real Listen pipeline
# (Listener -> Change/Event -> Directory/File -> Record); only the
# filesystem error is injected, via Listen::Filesystem.
#
# Each "scan" is the same recursive directory scan the polling adapter
# performs, so the real Event::Queue/Processor still deliver callbacks.
#
# Run with: ruby -Ilib demo/partial_readability_demo.rb

require 'fileutils'
require 'pathname'
require 'tmpdir'

require 'listen'

module PartialReadabilityDemo
  class Drill
    def initialize
      @root = Pathname.new(Dir.mktmpdir('listen-partial-read')).realpath
      @fs = Listen::Filesystem::Faulty.new
      Listen::Filesystem.backend = @fs
      @deliveries = []

      @listener = Listen::Listener.new(@root.to_s,
                                       force_polling: true,
                                       latency: 10,
                                       wait_for_delay: 0.05) do |modified, added, removed|
        @deliveries << { modified: _rel(modified),
                         added: _rel(added),
                         removed: _rel(removed) }.reject { |_, v| v.empty? }
      end

      @listener.start
      sleep 0.3 # let the adapter build the initial record
    end

    def run
      _section('1. BASELINE - both subtrees readable')
      _populate
      _scan
      @approved = _files
      _report

      _section('2. MAINTENANCE - beta becomes unreadable, alpha keeps changing')
      # Deny enumeration of beta and everything below it, as a chmod 000 /
      # maintenance ACL on the subtree would. lstat of the entries inside
      # is still possible; only directory listing is denied.
      _archive_paths.each do |path|
        @fs.inject(path, Errno::EACCES, nil, ops: [:entries, :children])
      end
      _mutate_during_outage
      _scan
      _report

      _section('3. RECOVERY - beta readable again, snapshot catches up')
      _archive_paths.each { |path| @fs.clear(path) }
      _scan
      _report

      _section('4. COVERAGE LEDGER - gaps still visible after recovery')
      _print_gaps
    ensure
      @listener.stop
      Listen::Filesystem.reset!
      FileUtils.rm_rf(@root.to_s)
    end

    private

    def _archive_path
      @root.join('beta')
    end

    def _archive_paths
      archive = _archive_path
      [archive, archive.join('secrets')]
    end

    def _config
      @root.join('alpha')
    end

    def _section(title)
      puts "\n#{title}\n#{'-' * title.length}"
    end

    def _populate
      _archive_path.mkpath
      _config.mkpath
      _archive_path.join('db.yml').write("database: primary\n")
      _archive_path.join('secrets').mkpath
      _archive_path.join('secrets/token.yml').write("token: v1\n")
      _config.join('app.yml').write("app: v1\n")
    end

    def _mutate_during_outage
      # Changes inside the unreadable subtree: unobservable until recovery.
      _archive_path.join('db.yml').write("database: replica # changed while unreadable\n")
      _archive_path.join('secrets/token.yml').write("token: v2 # changed while unreadable\n")
      _archive_path.join('secrets/extra.yml').write("extra: new\n")
      # Separate readable tree: must keep reporting incrementally.
      _config.join('app.yml').write("app: v2\n")
      _config.join('worker.yml').write("worker: new\n")
    end

    def _scan
      _snapshots.each_value do |snapshot|
        Listen::Directory.scan(snapshot, '.', recursive: true)
      end
      sleep 0.4 # let the real Event::Processor deliver
    end

    def _snapshots
      @listener.instance_variable_get(:@backend).snapshots
    end

    def _record
      _snapshots.values.first.record
    end

    # Flatten the record's tree into relative path => file metadata, so
    # the whole-tree state can be compared before and after an outage.
    def _files
      tree = _record.instance_variable_get(:@tree)
      tree.each_with_object({}) do |(dir_key, entries), result|
        entries.each do |basename, data|
          next unless data.is_a?(Hash) && data.key?(:mtime)
          result[::File.join(dir_key, basename)] = data
        end
      end
    end

    def _tree_changes
      current = _files
      keys = (@approved.keys | current.keys).sort
      keys.each_with_object({}) do |key, result|
        before = @approved[key]
        after = current[key]
        next if before == after
        result[key] = if before.nil? then :added
        elsif after.nil? then :removed
        else :modified
        end
      end
    end

    def _report
      @listener.coverage.each do |root, status|
        puts "root #{root}"
        puts "  complete=#{status[:complete]} scanned=#{status[:scanned]} " \
             "unreadable=#{status[:unreadable_paths].inspect}"
      end
      puts "  confirmed deliveries: #{@deliveries.inspect}"
      record = _record
      puts "  record beta dir entries  = #{record.dir_entries('beta').inspect}"
      puts "  record alpha dir entries = #{record.dir_entries('alpha').inspect}"
      %w[beta/db.yml beta/secrets/token.yml beta/secrets/extra.yml alpha/worker.yml].each do |rel|
        puts "  record #{rel} = #{record.file_data(rel).inspect}"
      end
      puts "  whole-tree state vs baseline: #{_tree_changes.inspect}"
    end

    def _print_gaps
      _record.coverage[:gaps].each do |gap|
        opened = format('%.3f', gap[:opened_at])
        closed = gap[:closed_at] ? format('%.3f', gap[:closed_at]) : '-'
        span = gap[:closed_at] ? format('%.3fs', gap[:closed_at] - gap[:opened_at]) : 'still open'
        puts "  #{gap[:path]} opened=#{opened} closed=#{closed} " \
             "span=#{span} exception=#{gap[:exception]} by=#{gap[:closed_by].inspect}"
      end
    end

    def _rel(paths)
      paths.map { |path| Pathname.new(path.sub("#{@root}/", '')).to_s }
    end
  end
end

PartialReadabilityDemo::Drill.new.run
