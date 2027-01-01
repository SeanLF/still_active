# frozen_string_literal: true

source "https://rubygems.org"

# Specify your gem's dependencies in still_active.gemspec
gemspec

group :development, :test do
  gem "bundler-audit"
  gem "debug"
  gem "faker"
  gem "json_schemer"
  gem "rake", ">= 13.0"
  gem "rspec", ">= 4.0.0.beta1"
  # 1.4 needs Ruby 3.4; lift this when Ruby 3.3 support is dropped.
  gem "simplecov", "~> 1.3.2", require: false
  gem "standard"
  gem "standard-rspec"
  gem "vcr"
  gem "webmock"
end
