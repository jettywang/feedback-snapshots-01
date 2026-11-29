#
# Copyright (c) 2013-2026 Hal Brodigan (postmodern.mod3 at gmail.com)
#
# bundler-audit is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# bundler-audit is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with bundler-audit.  If not, see <https://www.gnu.org/licenses/>.
#

require 'bundler/audit/scanner'
require 'bundler/audit/version'
require 'bundler/audit/attempt'
require 'bundler/audit/cli/formats'

require 'thor'
require 'bundler/audit/cli/thor_ext/shell/basic/say_error'
require 'bundler'

module Bundler
  module Audit
    #
    # The `bundle-audit` command.
    #
    class CLI < ::Thor

      default_task :check
      map '--version' => :version

      desc 'check [DIR]', 'Checks the Gemfile.lock for insecure dependencies'
      method_option :quiet, type: :boolean, aliases: '-q'
      method_option :verbose, type: :boolean, aliases: '-v'
      method_option :ignore, type: :array, aliases: '-i'
      method_option :update, type: :boolean, aliases: '-u'
      method_option :database, type: :string, aliases: '-D',
                               default: Database::DEFAULT_PATH
      method_option :format, type: :string, default: 'text', aliases: '-F'
      method_option :config, type: :string, aliases: '-c', default: '.bundler-audit.yml'
      method_option :gemfile_lock, type: :string, aliases: '-G',
                                   default: 'Gemfile.lock'
      method_option :output, type: :string, aliases: '-o'
      method_option :release_dir, type: :string
      method_option :attempt_id, type: :string
      method_option :actor, type: :string

      def check(dir=Dir.pwd)
        unless File.directory?(dir)
          say_error "No such file or directory: #{dir}", :red
          exit 1
        end

        begin
          extend Formats.load(options[:format])
        rescue Formats::FormatNotFound
          say_error "Unknown format: #{options[:format]}", :red
          exit 1
        end

        if !Database.exists?(options[:database])
          download(options[:database])
        elsif options[:update]
          update(options[:database])
        end

        attempt = start_attempt(dir)

        begin
          check_with_attempt(dir,attempt)
        rescue Attempt::Error => error
          if attempt
            fail_attempt(attempt,error)
          else
            say_error error.message, :red
            exit 1
          end
        end
      end

      desc 'stats', 'Prints ruby-advisory-db stats'
      method_option :quiet, type: :boolean, aliases: '-q'

      def stats(path=Database::DEFAULT_PATH)
        database = Database.new(path)

        puts "ruby-advisory-db:"
        puts "  advisories:\t#{database.size} advisories"
        puts "  last updated:\t#{database.last_updated_at}"

        if (commit_id = database.commit_id)
          puts "  commit:\t#{commit_id}"
        end
      end

      desc 'download', 'Downloads ruby-advisory-db'
      method_option :quiet, type: :boolean, aliases: '-q'

      def download(path=Database::DEFAULT_PATH)
        if Database.exists?(path)
          say "Database already exists", :yellow
          return
        end

        say("Download ruby-advisory-db ...") unless options.quiet?

        begin
          Database.download(path: path, quiet: options.quiet?)
        rescue Database::DownloadFailed => error
          say error.message, :red
          exit 1
        end

        stats(path) unless options.quiet?
      end

      desc 'update', 'Updates the ruby-advisory-db'
      method_option :quiet, type: :boolean, aliases: '-q'

      def update(path=Database::DEFAULT_PATH)
        unless Database.exists?(path)
          download(path)
          return
        end

        say("Updating ruby-advisory-db ...") unless options.quiet?

        database = Database.new(path)

        begin
          case database.update!(quiet: options.quiet?)
          when true
            say("Updated ruby-advisory-db", :green) unless options.quiet?
          when nil
            if Bundler.git_present?
              unless options.quiet?
                say "Skipping update, ruby-advisory-db is not a git repository", :yellow
              end
            else
              say_error "Git is not installed!", :red
              exit 1
            end
          end
        rescue Database::UpdateFailed => error
          say error.message, :red
          exit 1
        end

        stats(path) unless options.quiet?
      end

      desc 'version', 'Prints the bundler-audit version'
      def version
        puts "bundler-audit #{VERSION}"
      end

      #
      # @note Silence deprecation warnings from Thor.
      #
      def self.exit_on_failure?
        true
      end

      protected

      #
      # Starts an attempt when a release directory was given.
      #
      # @param [String] dir
      #
      # @return [Attempt, nil]
      #
      def start_attempt(dir)
        release_dir = options[:release_dir]
        return nil unless release_dir

        attempt_id = options[:attempt_id] || ENV['BUNDLER_AUDIT_ATTEMPT_ID']

        unless attempt_id
          say_error "No attempt id given for release " \
                    "(use --attempt-id or BUNDLER_AUDIT_ATTEMPT_ID)", :red
          exit 1
        end

        lockfile_path = File.expand_path(options[:gemfile_lock],dir)

        Attempt.start(
          release_dir:   release_dir,
          attempt_id:    attempt_id,
          lockfile_path: lockfile_path,
          format:        options[:format],
          actor:         options[:actor]
        )
      rescue Attempt::Error => error
        say_error error.message, :red
        exit 1
      end

      #
      # Runs the scan, records the report, then publishes it.
      #
      # The findings gate is enforced independently of delivery: a vulnerable
      # report is still delivered, but the command exits non-zero.
      #
      # @param [String] dir
      # @param [Attempt, nil] attempt
      #
      def check_with_attempt(dir,attempt)
        database = Database.new(options[:database])
        scanner  = begin
                     Scanner.new(dir,options[:gemfile_lock],database,options[:config])
                   rescue Bundler::GemfileLockNotFound => exception
                     error = Attempt::Error.new(exception.message,
                                                reason: 'lockfile_not_found',
                                                stage: 'scan')
                     raise(error) if attempt

                     say exception.message, :red
                     exit 1
                   end

        report = scanner.report(ignore: options.ignore)
        output = open_output(attempt)

        begin
          if attempt
            attempt.record_report { |io| print_report(report,io) }
            attempt.deliver!
          else
            print_report(report,output)
          end
        ensure
          close_output(output,attempt)
        end

        exit(1) if report.vulnerable?
      end

      #
      # Opens the destination for the report.
      #
      # @param [Attempt, nil] attempt
      #
      # @return [IO]
      #
      def open_output(attempt)
        if attempt
          return nil
        end

        if options[:output]
          @output_opened = true

          begin
            File.new(options[:output],'w')
          rescue SystemCallError, IOError => error
            say_error "Could not open output #{options[:output].inspect}: " \
                      "#{error.message}", :red
            exit 1
          end
        else
          @output_opened = false
          $stdout
        end
      end

      #
      # Closes a report destination opened by {#open_output}.
      #
      def close_output(output,attempt)
        output.close if output && @output_opened
      rescue SystemCallError, IOError => error
        say_error "Could not finish writing output #{options[:output].inspect}: " \
                  "#{error.message}", :red
        exit 1
      end

      #
      # Records a failed attempt and exits with an independent reason.
      #
      # @param [Attempt] attempt
      # @param [Attempt::Error] error
      #
      # @note This method does not return.
      #
      def fail_attempt(attempt,error)
        begin
          attempt.fail!(reason: error.reason, message: error.message,
                        stage: error.stage)
        rescue Attempt::Error, SystemCallError, IOError
          # The failure is still reported below, even if it cannot be persisted.
        end

        say_error "audit attempt #{attempt.attempt_id} failed " \
                  "[#{error.stage}/#{error.reason}]: #{error.message}", :red
        exit 1
      end

      #
      # @abstract
      #
      def print_report(report)
        raise(NotImplementedError,"#{self.class}##{__method__} not defined")
      end

    end
  end
end
