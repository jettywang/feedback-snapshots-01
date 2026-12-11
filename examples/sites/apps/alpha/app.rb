# frozen_string_literal: true

module Alpha
	# Alpha is a site with a long response so we can observe generations draining.
	class Application
		def call(env)
			request = Rack::Request.new(env)
			
			case request.path
			when "/slow"
				# A streaming body that generates chunks lazily, so the response can
				# outlive a configuration reload:
				streaming = proc do |stream|
					20.times do |index|
						stream.write("alpha #{index}\n")
						stream.flush
						sleep 0.1
					end
				ensure
					stream.close
				end
				
				body = Protocol::HTTP::Body::Streamable::ResponseBody.new(streaming)
				
				[200, {"content-type" => "text/plain"}, body]
			else
				[200, {"content-type" => "text/plain"}, ["alpha #{Alpha::VERSION}\n"]]
			end
		end
	end
	
	VERSION = "1"
end
