# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "falcon/environment/server"
require "async/service/environment"

describe Falcon::Environment::Server do
	let(:evaluator) do
		Async::Service::Environment.build(subject, name: "localhost").evaluator
	end
	
	it "provides default server settings" do
		expect(evaluator).to have_attributes(
			url: be == "http://[::]:9292",
			authority: be == "localhost",
			timeout: be == nil,
			verbose: be == false,
			cache: be == false,
			access_log: be == nil,
			access_log_control: be == nil,
			access_log_capacity: be == Falcon::AccessLog::Sink::DEFAULT_CAPACITY,
		)
		expect(evaluator.client_endpoint).to be_a(Async::HTTP::Endpoint)
	end
	
	it "makes a server with asynchronous access logging" do
		middleware = Module.new do
			def middleware
				Protocol::HTTP::Middleware::HelloWorld
			end
		end
		
		environment = Async::Service::Environment.build(subject, middleware, name: "localhost", access_log: "stderr").with(
			access_log_control: "/tmp/access-log-control",
		)
		
		evaluator = environment.evaluator
		server = evaluator.make_server(evaluator.client_endpoint)
		
		expect(server.access_log_dispatcher).to be_a(Falcon::AccessLog::Dispatcher)
		expect(server.access_log_dispatcher.destination.to_s).to be == "stderr"
	ensure
		server&.close(0.1)
	end
	
	it "prepares workers using the existing preparation hook" do
		instance = Object.new
		listener = Object.new
		
		expect(evaluator).to receive(:prepare!).with(instance)
		
		evaluator.prepare_worker!(instance, listener)
	end
end
