require_relative 'gc_observer'
require_relative 'app'
app { |env| APP.call(env) }
bind 'tcp://127.0.0.1:9292'
activate_control_app 'tcp://127.0.0.1:9293', { no_token: true }
threads 4, 8
workers 0
environment 'production'
