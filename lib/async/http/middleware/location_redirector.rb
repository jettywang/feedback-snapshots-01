# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2024-2026, by Samuel Williams.

require "protocol/http/middleware"
require "protocol/http/body/rewindable"
require "protocol/url/reference"

module Async
	module HTTP
		# @namespace
		module Middleware
			# A client wrapper which transparently handles redirects to a given maximum number of hops.
			#
			# The default implementation will only follow relative locations (i.e. those without a scheme) and will switch to GET if the original request was not a GET.
			#
			# The best reference for these semantics is defined by the [Fetch specification](https://fetch.spec.whatwg.org/#http-redirect-fetch).
			#
			# | Redirect using GET                        | Permanent | Temporary |
			# |:-----------------------------------------:|:---------:|:---------:|
			# | Allowed                                   | 301       | 302       |
			# | Preserve original method                  | 308       | 307       |
			#
			# For the specific details of the redirect handling, see:
			# - <https://datatracker.ietf.org/doc/html/rfc7231#section-6-4-2> 301 Moved Permanently.
			# - <https://datatracker.ietf.org/doc/html/rfc7231#section-6-4-3> 302 Found.
			# - <https://datatracker.ietf.org/doc/html/rfc7538 308 Permanent Redirect.
			# - <https://datatracker.ietf.org/doc/html/rfc7231#section-6-4-7> 307 Temporary Redirect.
			#
			class LocationRedirector < ::Protocol::HTTP::Middleware
				# Raised when the maximum number of redirects has been exceeded.
				class TooManyRedirects < StandardError
				end
				
				# Header keys which should be deleted when changing a request from a POST to a GET as defined by <https://fetch.spec.whatwg.org/#request-body-header-name>.
				PROHIBITED_GET_HEADERS = [
					"content-encoding",
					"content-language",
					"content-location",
					"content-type",
				]
				
				# maximum_hops is the max number of redirects. Set to 0 to allow 1 request with no redirects.
				def initialize(app, maximum_hops = 3)
					super(app)
					
					@maximum_hops = maximum_hops
				end
				
				# The maximum number of hops which will limit the number of redirects until an error is thrown.
				attr :maximum_hops
				
				# Determine whether the redirect should switch the request method to GET.
				# @parameter request [Protocol::HTTP::Request] The original request.
				# @parameter response [Protocol::HTTP::Response] The redirect response.
				# @returns [Boolean] Whether the method should be changed to GET.
				def redirect_with_get?(request, response)
					# We only want to switch to GET if the request method is something other than get, e.g. POST.
					if request.method != GET
						# According to the RFC, we should only switch to GET if the response is a 301 or 302:
						return response.status == 301 || response.status == 302
					end
				end
				
				# Handle a redirect to a relative location.
				#
				# @parameter request [Protocol::HTTP::Request] The original request, which you can modify if you want to handle the redirect.
				# @parameter location [String] The relative location to redirect to.
				# @returns [Boolean] True if the redirect was handled, false if it was not.
				def handle_redirect(request, location)
					uri = URI.parse(location)
					
					if uri.absolute?
						return false
					end
					
					# Update the path of the request:
					request.path = ::Protocol::URL::Reference[request.path] + location
					
					# Follow the redirect:
					return true
				end
				
				# Make a request, transparently following redirects up to {maximum_hops} times.
				# @parameter request [Protocol::HTTP::Request] The request to send.
				# @returns [Protocol::HTTP::Response] The final response.
				def call(request)
					# We don't want to follow redirects for HEAD requests:
					return super if request.head?

					# The redirect contract is captured when the request is accepted. Raising or lowering `maximum_hops` afterwards (for example, while hot-reloading configuration) must not change how many hops this request is allowed to follow.
					maximum_hops = @maximum_hops

					body = ::Protocol::HTTP::Body::Rewindable.wrap(request)
					hops = 0

					# The response we currently own and must release if we leave this method abnormally (e.g. the client cancels while we are reading a redirect body).
					response = nil

					begin
						while true
							response = super(request)

							unless response.redirection?
								# The final response is handed over to the caller, together with its (unread) body:
								result = response
								response = nil
								return result
							end

							# Get the redirect location:
							location = response.headers["location"]

							unless location
								# This is a redirect we cannot follow, so return it as-is, including its body:
								result = response
								response = nil
								return result
							end

							# Determine whether the redirect is followable before consuming the response body, so that a redirect returned to the caller keeps its body intact. `handle_redirect` only mutates the request when it returns true.
							unless handle_redirect(request, location)
								result = response
								response = nil
								return result
							end

							# We have followed `hops` redirects already. Following this one would exceed the contract captured above, so release the intermediate response and report the failure without issuing another request. We close rather than drain the response, because its body will be discarded and we do not want to wait for it (or hold its connection) any longer than necessary.
							if hops >= maximum_hops
								response.close
								response = nil

								raise TooManyRedirects, "Redirected #{hops + 1} times, exceeded maximum!"
							end

							hops += 1

							# Capture whether the method is preserved before releasing the redirect response:
							preserve_method = response.preserve_method?

							# Release the redirect response (and therefore its connection) before issuing the next request. This also makes the connection available to other tasks while this request is between hops.
							response.finish
							response = nil

							# Ensure the request (body) is finished and set to nil before we manipulate the request:
							request.finish

							if request.method == GET or preserve_method
								# We (might) need to rewind the body so that it can be submitted again:
								body&.rewind
								request.body = body
							else
								# We are changing the method to GET:
								request.method = GET

								# We will no longer be submitting the body:
								body = nil

								# Remove any headers which are not allowed in a GET request:
								PROHIBITED_GET_HEADERS.each do |header|
									request.headers.delete(header)
								end
							end
						end
					ensure
						# If we are leaving abnormally (for example, the task was cancelled while reading an intermediate response), the response is still ours to release. Closing it promptly discards any remaining body and releases the connection (or, for HTTP/2, resets the stream) instead of leaving it checked out of the pool.
						response&.close
					end
				end
			end
		end
	end
end
