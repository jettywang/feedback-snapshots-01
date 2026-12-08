# frozen_string_literal: true

require 'sequel'

# Applies the shared, idempotent schema to both independent clusters.
schema = File.read(File.expand_path('../sql/schema.sql', __dir__))
%w[OLD NEW].each do |role|
  url = "postgres://#{ENV['LAB_USER']}:#{ENV['LAB_PASSWORD']}@" \
        "#{ENV["LAB_#{role}_HOST"]}:#{ENV["LAB_#{role}_PORT"]}/#{ENV['LAB_DB']}"
  db = Sequel.connect(url)
  db.execute(schema)
  tables = db.fetch(
    "SELECT table_name FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name",
  ).map { |r| r[:table_name] }
  puts "#{role}: schema applied (#{tables.join(', ')})"
  db.disconnect
end
