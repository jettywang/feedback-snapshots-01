# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "falcon/site"

require "protocol/http/body/buffered"
require "protocol/http/request"
require "protocol/http/response"

describe Falcon::Site do
	let(:state) {{version: 1}}
	
	let(:application) do
		current = state
		lambda do |request|
			Protocol::HTTP::Response[200, {"content-type" => "text/plain"}, ["version #{current[:version]}"]]
		end
	end
	
	let(:loader) do
		current = state
		proc do
			[application, {version: current[:version]}, ["test"]]
		end
	end
	
	let(:site) do
		subject.new(name: "alpha", loader: loader)
	end
	
	it "starts unavailable when the initial candidate fails" do
		site = subject.new(name: "broken", loader: proc{raise "boom"})
		
		status = site.status
		expect(status[:state]).to be == "failed"
		expect(status[:failed_reloads]).to be == 1
		expect(status[:last_error]).to be(:include?, "boom")
		
		response = site.call(Protocol::HTTP::Request["GET", "/", {}])
		expect(response.status).to be == 503
	end
	
	it "can repair a site whose initial candidate failed" do
		site = subject.new(name: "broken", loader: proc{raise "boom"})
		
		expect(site.reload{application}).to be == true
		expect(site.status[:state]).to be == "healthy"
		expect(site.call(Protocol::HTTP::Request["GET", "/", {}]).read).to be == "version 1"
	end
	
	it "starts at generation 1" do
		expect(site.generation).to be == 1
		expect(site.content).to be == {version: 1}
	end
	
	it "reports the effective generation and content" do
		status = site.status
		
		expect(status[:effective_generation]).to be == 1
		expect(status[:content]).to be == {version: 1}
		expect(status[:in_flight]).to be == 0
		expect(status[:state]).to be == "healthy"
		expect(status[:pid]).to be == Process.pid
	end
	
	it "annotates responses with the site and generation" do
		response = site.call(Protocol::HTTP::Request["GET", "/", {}])
		
		expect(response.headers["x-falcon-site"]).to be == ["alpha"]
		expect(response.headers["x-falcon-generation"]).to be == ["1"]
	end
	
	with "#reload" do
		it "activates a new generation" do
			expect(site.reload{[application, {version: 2}, ["test"]]}).to be == true
			
			expect(site.generation).to be == 2
			expect(site.content).to be == {version: 2}
			expect(site.status[:effective_generation]).to be == 2
		end
		
		it "skips a candidate whose content is unchanged" do
			expect(site.reload).to be == true
			
			expect(site.generation).to be == 1
			expect(site.status[:skipped_reloads]).to be == 1
			expect(site.status[:reloads]).to be == 0
		end
		
		it "skips a loader candidate whose content is unchanged" do
			# The loader describes the same content but the fingerprint is absent:
			site = subject.new(name: "alpha", loader: proc{[application, {version: 1}, ["test"]]})
			
			expect(site.reload).to be == true
			expect(site.generation).to be == 1
			expect(site.status[:skipped_reloads]).to be == 1
		end
		
		it "records a receipt for activated, skipped and failed reloads" do
			expect(site.reload).to be == true
			receipt = site.status[:last_reload]
			expect(receipt[:skipped]).to be == true
			expect(receipt[:activated]).to be == false
			expect(receipt[:effective_generation]).to be == 1
			
			site.reload{[application, {version: 2}, ["test"]]}
			receipt = site.status[:last_reload]
			expect(receipt[:activated]).to be == true
			expect(receipt[:previous_generation]).to be == 1
			expect(receipt[:effective_generation]).to be == 2
			
			expect(site.reload{raise "candidate failed"}).to be == false
			receipt = site.status[:last_reload]
			expect(receipt[:activated]).to be == false
			expect(receipt[:skipped]).to be == false
			expect(receipt[:error]).to be(:include?, "candidate failed")
			expect(receipt[:effective_generation]).to be == 2
		end
		
		it "serializes concurrent reloads" do
			results = 10.times.map do |index|
				Thread.new do
					Thread.current.report_on_exception = false
					site.reload(force: true, content: {version: index + 2}){[application, {version: index + 2}, ["test"]]}
				end
			end.map(&:value)
			
			expect(results.all?).to be == true
			
			status = site.status
			expect(status[:reloads]).to be == 10
			expect(status[:in_flight]).to be == 0
			expect(status[:effective_generation]).to be == 11
			expect(status[:generations].count{|generation| generation[:state] == "active"}).to be == 1
		end
		
		it "keeps the old generation serving in-flight responses" do
			state[:version] = 1
			response = site.call(Protocol::HTTP::Request["GET", "/", {}])
			
			expect(site.in_flight).to be == 1
			
			state[:version] = 2
			site.reload{[application, {version: 2}, ["test"]]}
			
			# The old body is still reading the old generation:
			expect(response.read).to be == "version 1"
			
			# The old generation is drained and closed:
			status = site.status
			expect(status[:effective_generation]).to be == 2
			expect(status[:in_flight]).to be == 0
			expect(status[:generations].map{|generation| generation[:state]}).to be == ["active", "closed"]
		end
		
		it "does not interrupt the current generation when a candidate fails" do
			state[:version] = 1
			response = site.call(Protocol::HTTP::Request["GET", "/", {}])
			
			expect(site.reload{raise "candidate failed"}).to be == false
			
			expect(site.generation).to be == 1
			expect(site.content).to be == {version: 1}
			expect(site.status[:failed_reloads]).to be == 1
			expect(site.status[:last_error]).to be(:include?, "candidate failed")
			
			expect(response.read).to be == "version 1"
			expect(site.in_flight).to be == 0
		end
		
		it "does not leak fibers when reloading repeatedly" do
			baseline = site.status[:fibers]
			
			20.times do |index|
				state[:version] = index + 2
				site.reload
			end
			
			GC.start
			
			expect(site.status[:fibers] - baseline).to be <= 4
			expect(site.status[:in_flight]).to be == 0
		end
		
		it "serves requests via the current generation" do
			response = site.call(Protocol::HTTP::Request["GET", "/", {}])
			expect(response.read).to be == "version 1"
			
			state[:version] = 2
			site.reload{[application, {version: 2}, ["test"]]}
			
			response = site.call(Protocol::HTTP::Request["GET", "/", {}])
			expect(response.read).to be == "version 2"
		end
	end
	
	with "#call" do
		it "releases the generation for an empty response" do
			empty = proc do
				[lambda{|request| Protocol::HTTP::Response[204, {}, nil]}, {version: 1}, ["empty"]]
			end
			
			site = subject.new(name: "empty", loader: empty)
			response = site.call(Protocol::HTTP::Request["GET", "/", {}])
			
			expect(response.status).to be == 204
			expect(site.in_flight).to be == 0
		end
	end
end
