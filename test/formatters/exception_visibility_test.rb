require_relative "../test_helper"

module SemanticLogger
  module Formatters
    # The `exception_visibility` option: how much of a logged exception each recipient may see.
    class ExceptionVisibilityTest < Minitest::Test
      include BacktraceCleanerFixtures

      # A backtrace frame that is already relative, so it is public as it is.
      RELATIVE_FRAME = "lib/tasks/ship.rake:7:in '<main>'".freeze

      # A frame of the cause, under the application root.
      CAUSE_FRAME = "/app/models/line_item.rb:3:in 'LineItem#save'".freeze

      # The frames of the logged exception, and of the one that caused it.
      OUTER_BACKTRACE = [GEM_FRAME, APP_FRAME, GEM_FRAME, RELATIVE_FRAME].freeze
      INNER_BACKTRACE = [CAUSE_FRAME, GEM_FRAME].freeze

      # The outer frames an external recipient may see: the application root left out, the gem
      # frames dropped.
      PUBLIC_STACK_TRACE = [CLEANED_FRAME, RELATIVE_FRAME].freeze

      describe "exception_visibility" do
        # The appender the formatters write to, passed as the logger of the formatted entry.
        def appender
          @appender ||= SemanticLogger::Appender::IO.new(StringIO.new)
        end

        # A nested exception with synthetic backtraces: an ArgumentError that a RuntimeError was
        # raised from. Both messages hold sensitive data that an external recipient must not see.
        def build_nested_exception
          inner = ArgumentError.new("invalid account id=123456")
          inner.set_backtrace(INNER_BACKTRACE)
          begin
            begin
              raise inner
            rescue ArgumentError
              raise "Failed to ship order_id=42"
            end
          rescue RuntimeError => outer
            outer.set_backtrace(OUTER_BACKTRACE)
            outer
          end
        end

        def build_log(exception)
          log           = SemanticLogger::Log.new("ExceptionVisibilityTest", :error)
          log.message   = "Order shipment failed"
          log.exception = exception
          log
        end

        def json_lines(stream)
          stream.string.lines.map { |line| JSON.parse(line) }
        end

          describe "across appenders" do
          let(:internal_stream) { StringIO.new }
          let(:external_stream) { StringIO.new }

          let(:internal_appender) do
            SemanticLogger::Appender::IO.new(internal_stream, formatter: Json.new(time_format: :notime))
          end

          let(:external_appender) do
            SemanticLogger::Appender::IO.new(
              external_stream,
              formatter: Json.new(time_format: :notime, exception_visibility: :external, application_root: "/app")
            )
          end

          # Two entries with identical nested exceptions, passed through the same two appenders in
          # swapped order: the first is written internally before it is written for the external
          # recipient, the second the other way around.
          it "gives each recipient the exception information it may see, in either appender order" do
            log_a = build_log(build_nested_exception)
            log_b = build_log(build_nested_exception)

            internal_appender.log(log_a)
            external_appender.log(log_a)
            external_appender.log(log_b)
            internal_appender.log(log_b)

            internal_a, internal_b = json_lines(internal_stream)
            external_a, external_b = json_lines(external_stream)

            # Writing one representation first does not change the other.
            assert_equal internal_a, internal_b
            assert_equal external_a, external_b

            # The internal record keeps the full exception: message, stack frames, and cause.
            exception = internal_a["exception"]
            assert_equal "RuntimeError", exception["name"]
            assert_equal "Failed to ship order_id=42", exception["message"]
            assert_equal OUTER_BACKTRACE, exception["stack_trace"]
            cause = exception["cause"]
            assert_equal "ArgumentError", cause["name"]
            assert_equal "invalid account id=123456", cause["message"]
            assert_equal INNER_BACKTRACE, cause["stack_trace"]

            # The external representation keeps the log entry's own information.
            assert_equal "Order shipment failed", external_a["message"]
            assert_equal "error", external_a["level"]
            assert_equal "ExceptionVisibilityTest", external_a["name"]

            # Of the exception it keeps the class, the comparable event identifier, the visibility
            # it was written with, and the public stack trace: no message, no cause, no gem paths.
            exception = external_a["exception"]
            assert_equal "RuntimeError", exception["name"]
            assert_equal log_a.exception_fingerprint, exception["fingerprint"]
            assert_equal "external", exception["visibility"]
            assert_equal PUBLIC_STACK_TRACE, exception["stack_trace"]
            refute exception.key?("message"), exception.inspect
            refute exception.key?("cause"), exception.inspect
            refute exception.key?("details"), exception.inspect

            # The identical exceptions have the same fingerprint, so the external report can be
            # matched with the internal record of the same event.
            assert_equal log_a.exception_fingerprint, log_b.exception_fingerprint
            assert_equal log_b.exception_fingerprint, external_b["exception"]["fingerprint"]

            # Reading the original records afterwards still gives the full exceptions.
            assert_equal OUTER_BACKTRACE, log_a.exception.backtrace
            assert_equal "Failed to ship order_id=42", log_a.exception.message
            assert_equal INNER_BACKTRACE, log_a.exception.cause.backtrace
            assert_equal "invalid account id=123456", log_a.exception.cause.message
            assert_equal OUTER_BACKTRACE, log_b.exception.backtrace
          end
        end

          describe ":external" do
          let(:log) { build_log(build_nested_exception) }

          def external_json(**args)
            Json.new(time_format: :notime, exception_visibility: :external, application_root: "/app", **args)
          end

          # The note the text formatters write after the exception's class for an external recipient.
          def external_note
            "fingerprint: #{log.exception_fingerprint}, visibility: external"
          end

          it "cleans the public stack trace with the formatter's cleaner, as usual" do
            formatter = external_json(backtrace_cleaner: AppCleaner.new)
            exception = formatter.call(log, appender).then { |json| JSON.parse(json)["exception"] }

            assert_equal [CLEANED_FRAME], exception["stack_trace"]
          end

          it "cleans the public stack trace with the application's cleaner, as usual" do
            SemanticLogger.backtrace_cleaner = AppCleaner.new
            exception = JSON.parse(external_json.call(log, appender))["exception"]

            assert_equal [CLEANED_FRAME], exception["stack_trace"]
          ensure
            SemanticLogger.backtrace_cleaner = nil
          end

          it "writes the public exception in the Default formatter" do
            output = Default.new(exception_visibility: :external, application_root: "/app").call(log, appender)

            assert_includes output, "-- Exception: RuntimeError (#{external_note})"
            assert_includes output, PUBLIC_STACK_TRACE.join("\n")
            refute_includes output, "Failed to ship"
            refute_includes output, "Cause:"
            refute_includes output, "invalid account"
            refute_includes output, GEM_FRAME
          end

          it "writes the public exception in the Color formatter" do
            formatter = Color.new(exception_visibility: :external, application_root: "/app")
            output    = formatter.call(log, appender)

            assert_includes output, "(#{external_note})"
            refute_includes output, "Failed to ship"
            refute_includes output, "invalid account"
          end

          it "writes the public exception on one line in the OneLine formatter" do
            output = OneLine.new(exception_visibility: :external, application_root: "/app").call(log, appender)

            assert_includes output, "-- Exception: RuntimeError (#{external_note})"
            refute_includes output, "\n"
            refute_includes output, "Failed to ship"
            refute_includes output, "invalid account"
          end

          it "omits the exception message from the Pattern formatter" do
            formatter = Pattern.new(pattern:              "%{message} %{exception_message}",
                                    exception_visibility: :external, application_root: "/app")
            output    = formatter.call(log, appender)

            refute_includes output, "Failed to ship"
            refute_includes output, "invalid account"
          end

          it "omits the exception details" do
            formatter = external_json(log_exception_details: true)
            exception = JSON.parse(formatter.call(log, appender))["exception"]

            refute exception.key?("details"), exception.inspect
          end

          it "writes an empty public stack trace for an exception without public frames" do
            log.exception.set_backtrace([GEM_FRAME])
            exception = JSON.parse(external_json.call(log, appender))["exception"]

            assert_equal [], exception["stack_trace"]
          end

          it "leaves the exception and the entry unchanged" do
            external_json.call(log, appender)

            assert_equal OUTER_BACKTRACE, log.exception.backtrace
            assert_equal INNER_BACKTRACE, log.exception.cause.backtrace
            assert_equal "Failed to ship order_id=42", log.exception.message
          end
        end

          describe "the option" do
          it "defaults to :internal" do
            assert_equal :internal, Json.new.exception_visibility
          end

          it "rejects an unknown visibility" do
            error = assert_raises(ArgumentError) { Json.new(exception_visibility: :public) }

            assert_includes error.message, "Expected :exception_visibility to be one of [:internal, :external]"
            assert_raises(ArgumentError) { Raw.new.exception_visibility = :none }
          end

          it "can be assigned after the formatter was built" do
            formatter                      = Raw.new
            formatter.exception_visibility = :external
            formatter.application_root     = "/app"
            log                            = build_log(build_nested_exception)
            exception                      = formatter.call(log, appender)[:exception]

            assert_equal PUBLIC_STACK_TRACE, exception[:stack_trace]
            refute exception.key?(:message), exception.inspect
          end
        end
      end
    end
  end
end
