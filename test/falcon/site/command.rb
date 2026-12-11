# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "falcon/site/command"

require "sus/fixtures/temporary_directory_context"

describe Falcon::Site::Command do
	include Sus::Fixtures::TemporaryDirectoryContext
	
	let(:path) {File.join(root, "sites.yml")}
	
	before do
		FileUtils.mkdir_p(File.join(root, "apps", "alpha"))
		FileUtils.mkdir_p(File.join(root, "apps", "beta"))
		
		File.write(File.join(root, "apps", "alpha", "config.ru"), "run ->(env) { [200, {}, [\"alpha\"]] }\n")
		File.write(File.join(root, "apps", "beta", "config.ru"), "run ->(env) { [200, {}, [\"beta\"]] }\n")
		
		File.write(path, <<~YAML)
			sites:
			  - name: alpha
			    authority: alpha.localhost
			    path: apps/alpha/config.ru
			  - name: beta
			    authority: beta.localhost
			    path: apps/beta/config.ru
		YAML
	end
	
	let(:command) do
		subject["--bind", "http://localhost:8080", path]
	end
	
	it "parses the registry" do
		entries = command.registry
		
		expect(entries.map{|entry| entry[:name]}).to be == ["alpha", "beta"]
		expect(entries.map{|entry| entry[:authority]}).to be == ["alpha.localhost", "beta.localhost"]
		expect(entries.first[:path]).to be == File.join(root, "apps", "alpha", "config.ru")
	end
	
	it "builds sites from the registry" do
		sites = command.sites
		
		expect(sites.map(&:name)).to be == ["alpha", "beta"]
		expect(sites.map(&:authority)).to be == ["alpha.localhost", "beta.localhost"]
	end
	
	it "builds a host with the sites" do
		expect(command.host.sites.map(&:name)).to be == ["alpha", "beta"]
	end
	
	it "rejects a registry without a sites list" do
		File.write(path, "hello: world\n")
		
		expect{command.registry}.to raise_exception(ArgumentError, message: be(:include?, "`sites`"))
	end
end
