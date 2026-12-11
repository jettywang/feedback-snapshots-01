# frozen_string_literal: true

module Beta
	# Beta is a short-request health site.
	class Application
		def call(env)
			[200, {"content-type" => "text/plain"}, ["beta #{Beta::VERSION}\n"]]
		end
	end
	
	VERSION = "1"
end
