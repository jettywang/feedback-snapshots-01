# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "falcon/access_log"
require "async"
require "protocol/http"
require "json"
require "stringio"

# A writer which blocks until released, simulating a receiver which has stopped
# reading.
class BlockingWriter
	def initialize
		@mutex = Mutex.new
		@condition = ConditionVariable.new
		@released = false
	end
	
	def write(string)
		@mutex.synchronize do
			@condition.wait(@mutex) until @released
		end
		
		string.bytesize
	end
	
	def flush
	end
	
	def close
	end
	
	def inspect
		"#<BlockingWriter>"
	end
	
	def release
		@mutex.synchronize do
			@released = true
			@condition.broadcast
		end
	end
end

# A writer which records everything written to it.
class CollectingWriter
	def initialize
		@buffer = String.new
		@mutex = Mutex.new
	end
	
	def write(string)
		@mutex.synchronize{@buffer << string}
		string.bytesize
	end
	
	def flush
	end
	
	def close
	end
	
	def inspect
		"#<CollectingWriter>"
	end
	
	# @parameter sequence [Integer] The sequence number.
	# @returns [String] A serialized record.
	def self.record(sequence)
		"{\"sequence\":#{sequence}}\n"
	end
	
	# @returns [Array(Hash)] The parsed records.
	def records
		@mutex.synchronize{@buffer.dup}.lines.map{|line| JSON.parse(line)}
	end
end

describe Falcon::AccessLog do
	with "destination" do
		it "parses unix destinations" do
			destination = Falcon::AccessLog::Destination.parse("unix:/tmp/access.sock")
			
			expect(destination).to have_attributes(
				scheme: be == :unix,
				options: be == {path: "/tmp/access.sock"},
			)
		end
		
		it "parses tcp destinations" do
			destination = Falcon::AccessLog::Destination.parse("tcp://127.0.0.1:9000")
			
			expect(destination).to have_attributes(
				scheme: be == :tcp,
				options: be == {host: "127.0.0.1", port: 9000},
			)
		end
		
		it "keeps the destination name separate from transport options" do
			destination = Falcon::AccessLog::Destination.parse("unix:/tmp/access.sock")
			
			expect(destination.to_s).to be == "unix:/tmp/access.sock"
			expect(destination.options).to be == {path: "/tmp/access.sock"}
		end
		
		it "treats a bare path as a unix socket" do
			destination = Falcon::AccessLog::Destination.parse("/tmp/access.sock")
			
			expect(destination.scheme).to be == :unix
		end
		
		it "compares destinations by value" do
			first = Falcon::AccessLog::Destination.parse("unix:/tmp/access.sock")
			second = Falcon::AccessLog::Destination.parse("unix:/tmp/access.sock")
			other = Falcon::AccessLog::Destination.parse("unix:/tmp/other.sock")
			
			expect(first).to be == second
			expect(first == other).to be == false
		end
		
		it "accepts writable objects" do
			io = StringIO.new
			destination = Falcon::AccessLog::Destination.parse(io)
			
			expect(destination.scheme).to be == :io
			expect(destination.options[:io]).to be_equal(io)
		end
	end
	
	with "dispatcher" do
		let(:dispatcher) {Falcon::AccessLog::Dispatcher.new}
		
		after do
			dispatcher.close(0.1)
		end
		
		it "drops records when no destination is configured" do
			expect(dispatcher.append("hello\n")).to be == false
			expect(dispatcher.status["sequence"]).to be == 1
		end
		
		it "assigns a unique sequence number to each record" do
			writer = CollectingWriter.new
			dispatcher.destination = writer
			
			10.times{|index| dispatcher.append(writer.class.record(index))}
			dispatcher.destination = nil
			dispatcher.drain(1.0)
			
			expect(writer.records.size).to be == 10
			expect(dispatcher.status["sequence"]).to be == 10
		end
		
		it "sends records accepted while a destination is active to that destination" do
			first = CollectingWriter.new
			second = CollectingWriter.new
			
			dispatcher.destination = first
			5.times{|index| dispatcher.append(CollectingWriter.record(index))}
			
			dispatcher.destination = second
			5.times{|index| dispatcher.append(CollectingWriter.record(index + 5))}
			
			dispatcher.destination = nil
			dispatcher.drain(1.0)
			
			expect(first.records.size).to be == 5
			expect(second.records.size).to be == 5
		end
		
		it "does not replace the sink when the destination is unchanged" do
			writer = CollectingWriter.new
			dispatcher.destination = writer
			
			5.times{dispatcher.append(CollectingWriter.record(1))}
			
			status = dispatcher.status
			dispatcher.destination = writer
			
			expect(dispatcher.status["sequence"]).to be == status["sequence"]
			expect(dispatcher.status["previous_sinks"]).to be == 0
		end
		
		it "never sends one record to two destinations" do
			first = CollectingWriter.new
			second = CollectingWriter.new
			
			dispatcher.destination = first
			100.times{|index| dispatcher.append(CollectingWriter.record(index))}
			
			dispatcher.destination = second
			100.times{|index| dispatcher.append(CollectingWriter.record(index + 100))}
			
			dispatcher.destination = nil
			dispatcher.drain(1.0)
			
			records = first.records + second.records
			expect(records.size).to be == 200
			expect(records.map{|record| record["sequence"]}.uniq.size).to be == 200
		end
		
		it "reports aggregate drop accounting" do
			writer = BlockingWriter.new
			bounded = Falcon::AccessLog::Dispatcher.new(capacity: 512)
			bounded.destination = writer
			
			100.times{bounded.append("x" * 128)}
			
			expect(bounded.dropped_records).to be > 0
			expect(bounded.write_errors).to be == 0
			
			writer.release
			bounded.close(0.1)
		end
		
		it "bounds the amount of buffered data when receivers are slow" do
			writer = BlockingWriter.new
			bounded = Falcon::AccessLog::Dispatcher.new(capacity: 1024)
			bounded.destination = writer
			
			accepted = 0
			1000.times do
				accepted += 1 if bounded.append("x" * 128)
			end
			
			expect(accepted).to be < 1000
			expect(bounded.queued_bytes).to be <= 1024
			
			writer.release
			bounded.close(0.1)
		end
	end
	
	with "control" do
		let(:dispatcher) {Falcon::AccessLog::Dispatcher.new}
		let(:path) {"/tmp/falcon-access-log-test.control"}
		let(:control) {Falcon::AccessLog::Control.new(dispatcher, path: path)}
		
		after do
			control.close
			dispatcher.close(0.1)
		end
		
		def dispatch(payload)
			control.send(:dispatch, payload)
		end
		
		it "reports its status" do
			response = dispatch({"command" => "status"})
			
			expect(response["ok"]).to be == true
			expect(response["status"]["destination"]).to be_nil
		end
		
		it "changes and clears the destination" do
			writer = StringIO.new
			response = dispatch({"command" => "set", "destination" => writer})
			expect(response["ok"]).to be == true
			expect(response["status"]["destination"]).to be == writer.inspect
			
			response = dispatch({"command" => "clear"})
			expect(response["ok"]).to be == true
			expect(response["status"]["destination"]).to be_nil
		end
		
		it "reports unknown commands" do
			response = dispatch({"command" => "wat"})
			
			expect(response["ok"]).to be == false
		end
	end
	
	with "middleware" do
		let(:app) do
			Class.new do
				def call(request)
					::Protocol::HTTP::Response[200, {}, ["ok"]]
				end
				
				def close
				end
			end.new
		end
		
		let(:dispatcher) {Falcon::AccessLog::Dispatcher.new}
		let(:middleware) {Falcon::AccessLog::Middleware.new(app, dispatcher)}
		
		after do
			dispatcher.close(0.1)
		end
		
		def request
			::Protocol::HTTP::Request["GET", "/hello", {"host" => "example.com"}]
		end
		
		it "records the response status" do
			writer = CollectingWriter.new
			dispatcher.destination = writer
			
			response = middleware.call(request)
			expect(response.status).to be == 200
			
			dispatcher.destination = nil
			dispatcher.drain(1.0)
			
			record = writer.records.first
			
			expect(record["method"]).to be == "GET"
			expect(record["path"]).to be == "/hello"
			expect(record["status"]).to be == 200
			expect(record["sequence"]).to be == 1
		end
		
		it "records failures" do
			writer = CollectingWriter.new
			dispatcher.destination = writer
			
			broken = Class.new do
				def call(request)
					raise "boom"
				end
				
				def close
				end
			end.new
			
			expect do
				Falcon::AccessLog::Middleware.new(broken, dispatcher).call(request)
			end.to raise_exception(RuntimeError, message: be == "boom")
			
			dispatcher.destination = nil
			dispatcher.drain(1.0)
			
			record = writer.records.first
			
			expect(record["error"]).to be =~ /boom/
			expect(record["status"]).to be_nil
		end
		
		it "never blocks the request when the receiver stops reading" do
			writer = BlockingWriter.new
			dispatcher.destination = writer
			
			started = Async::Clock.now
			
			100.times do
				response = middleware.call(request)
				expect(response.status).to be == 200
			end
			
			expect(Async::Clock.now - started).to be < 1.0
			
			writer.release
			dispatcher.close(0.1)
		end
	end
end
