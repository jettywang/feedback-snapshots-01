# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "falcon/site/host"
require "falcon/site/rack"
require "protocol/http/request"
require "protocol/http/response"
require "sus/fixtures/temporary_directory_context"
require "json"
require "fileutils"

describe Falcon::Site::Host do
	include Sus::Fixtures::TemporaryDirectoryContext
	
	let(:alpha_path) {File.join(root, "alpha.ru")}
	let(:beta_path) {File.join(root, "beta.ru")}
	
	before do
		File.write(alpha_path, "run ->(env) { [200, {\"content-type\" => \"text/plain\"}, [\"alpha v1\"]] }\n")
		File.write(beta_path, "run ->(env) { [200, {\"content-type\" => \"text/plain\"}, [\"beta v1\"]] }\n")
		
		# Construct the sites and host before a test mutates the files:
		host
	end
	
	let(:alpha) do
		Falcon::Site::Rack.build(name: "alpha", path: alpha_path, authority: "alpha.localhost")
	end
	
	let(:beta) do
		Falcon::Site::Rack.build(name: "beta", path: beta_path, authority: "beta.localhost")
	end
	
	let(:host) do
		subject.new([alpha, beta])
	end
	
	it "routes requests by authority" do
		request = Protocol::HTTP::Request["GET", "/", {}, authority: "alpha.localhost"]
		response = host.call(request)
		
		expect(response.read).to be == "alpha v1"
		expect(response.headers["x-falcon-site"]).to be == ["alpha"]
		expect(response.headers["x-falcon-generation"]).to be == ["1"]
	end
	
	it "reports the status of every site" do
		status = host.status
		
		expect(status[:pid]).to be == Process.pid
		expect(status[:sites].map{|site| site[:name]}).to be == ["alpha", "beta"]
		
		alpha_status = status[:sites].first
		expect(alpha_status[:effective_generation]).to be == 1
		expect(alpha_status[:content][:digest]).to be_a(String)
		expect(alpha_status[:in_flight]).to be == 0
	end
	
	it "replaces only the reloaded site's generation" do
		File.write(alpha_path, "run ->(env) { [200, {\"content-type\" => \"text/plain\"}, [\"alpha v2\"]] }\n")
		
		expect(alpha.reload).to be == true
		
		status = host.status
		alpha_status, beta_status = status[:sites]
		
		expect(alpha_status[:effective_generation]).to be == 2
		expect(alpha_status[:reloads]).to be == 1
		expect(beta_status[:effective_generation]).to be == 1
		expect(beta_status[:reloads]).to be == 0
		expect(beta_status[:skipped_reloads]).to be == 0
	end
	
	it "skips a reload whose content is unchanged" do
		expect(beta.reload).to be == true
		
		status = beta.status
		expect(status[:effective_generation]).to be == 1
		expect(status[:skipped_reloads]).to be == 1
		expect(status[:last_reload][:skipped]).to be == true
	end
	
	it "reloads only the site whose resources changed" do
		# Touch alpha without changing its content: alpha is skipped, and so is beta.
		FileUtils.touch(alpha_path)
		
		expect(alpha.reload).to be == true
		expect(alpha.status[:skipped_reloads]).to be == 1
		expect(beta.status[:reloads]).to be == 0
		
		# Change alpha's resources: only alpha activates a generation.
		File.write(alpha_path, "run ->(env) { [200, {\"content-type\" => \"text/plain\"}, [\"alpha v2\"]] }\n")
		
		expect(alpha.reload).to be == true
		expect(alpha.status[:effective_generation]).to be == 2
		expect(beta.status[:effective_generation]).to be == 1
	end
	
	it "keeps the other site serving when a candidate fails" do
		File.write(alpha_path, "this is not valid ruby (()\n")
		
		expect(alpha.reload).to be == false
		
		# Beta is unaffected:
		request = Protocol::HTTP::Request["GET", "/", {}, authority: "beta.localhost"]
		expect(host.call(request).read).to be == "beta v1"
		
		# Alpha still serves its previous generation:
		request = Protocol::HTTP::Request["GET", "/", {}, authority: "alpha.localhost"]
		response = host.call(request)
		expect(response.read).to be == "alpha v1"
		expect(response.headers["x-falcon-generation"]).to be == ["1"]
		
		alpha_status = host.status[:sites].first
		expect(alpha_status[:failed_reloads]).to be == 1
		expect(alpha_status[:last_error]).to be(:include?, "SyntaxError")
		expect(alpha_status[:effective_generation]).to be == 1
	end
	
	it "reloads from the current file contents" do
		File.write(alpha_path, "run ->(env) { [200, {\"content-type\" => \"text/plain\"}, [\"alpha v2\"]] }\n")
		
		expect(alpha.reload).to be == true
		expect(alpha.status[:effective_generation]).to be == 2
		
		request = Protocol::HTTP::Request["GET", "/", {}, authority: "alpha.localhost"]
		expect(host.call(request).read).to be == "alpha v2"
	end
	
	it "reports status on the shared path" do
		request = Protocol::HTTP::Request["GET", "/.falcon/status", {}, authority: "alpha.localhost"]
		response = host.call(request)
		
		expect(response.status).to be == 200
		
		status = JSON.parse(response.read)
		expect(status["in_flight"]).to be == 0
		expect(status["sites"].map{|site| site["name"]}).to be == ["alpha", "beta"]
		expect(status["sites"].first["effective_generation"]).to be == 1
		expect(status["sites"].first["content"]["digest"]).to be_a(String)
	end
	
	it "rejects requests that don't match any site" do
		request = Protocol::HTTP::Request["GET", "/", {}, authority: "unknown.localhost"]
		response = host.call(request)
		
		expect(response.status).to be == 404
	end
end
