# frozen_string_literal: true

# The host a gem is installed from decides which versions are available. It
# mustn't change what's reported about a file rubygems.org published, and a
# private gem mustn't pick up anything from a public gem with its name (#43).
RSpec.describe(StillActive::Workflow) do
  let(:checksums) { {"1.1.0" => "ab" * 32, "1.0.0" => "cd" * 32, "0.9.0" => "ef" * 32} }
  let(:public_versions) do
    [
      {"number" => "1.1.0", "created_at" => "2026-06-01T00:00:00.000Z", "licenses" => ["MIT"], "metadata" => {}},
      {"number" => "1.0.0", "created_at" => "2026-01-01T00:00:00.000Z", "licenses" => ["MIT", "Ruby"], "metadata" => {}},
      # Only this old version names the repository, as vcr and ice_cube do.
      {"number" => "0.9.0", "created_at" => "2020-01-01T00:00:00.000Z", "licenses" => ["GPL-2.0"], "metadata" => {"source_code_uri" => "https://github.com/o/shared_xyz"}}
    ].map { |row| row.merge("prerelease" => false, "platform" => "ruby", "ruby_version" => ">= 3.0", "sha" => checksums.fetch(row["number"])) }
  end

  before do
    allow(StillActive::HttpCache).to(receive(:ttl).and_return(nil))
    allow(StillActive::DepsDevClient).to(receive_messages(version_info: nil, project_scorecard: nil))
    allow(StillActive::RepositorySignals).to(receive(:for)) do |owner:, **|
      owner ? {check: "answered", archived: true, source: "github", last_commit_date: nil} : {check: "unknowable"}
    end
    stub_json("https://rubygems.org/api/v1/versions/shared_xyz.json", public_versions)
    stub_json("https://rubygems.org/api/v1/gems/shared_xyz.json", {"homepage_uri" => "https://docs.example.com"})
  end

  def stub_json(url, body, status: 200)
    stub_request(:get, url).to_return(status: status, body: body.to_json, headers: {"Content-Type" => "application/json"})
  end

  # A mirror's index has no licences or metadata, and its dates can be seconds off.
  def serve_from(source, numbers: checksums.keys, sums: checksums)
    rows = numbers.sort.map { |number| "#{number} |checksum:#{sums.fetch(number)},ruby:>= 3.0,created_at:2026-03-03T03:03:03Z" }
    stub_request(:get, "#{source}info/shared_xyz").to_return(status: 200, body: "---\n#{rows.join("\n")}\n")
  end

  def assess(source)
    StillActive.config.gems = [{name: "shared_xyz", version: "1.0.0", source_type: :rubygems, source_uri: source}]
    described_class.call["shared_xyz"].to_h
  end

  def published(answer) = allow(StillActive::DepsDevClient).to(receive(:published_file?).and_return(answer))

  hosts = ["https://gem.coop/", "https://gems.example.com/team/", "https://my-org.jfrog.io/artifactory/api/gems/remote/"]

  hosts.each do |host|
    it("reports a public file from #{host} exactly as from rubygems.org") do
      published(true)
      serve_from(host)

      expected = assess("https://rubygems.org/")
      expect(expected).to(include(license: "MIT, Ruby", archived: true, latest_version: "1.1.0"))
      expect(assess(host)).to(eq(expected))
    end

    it("takes nothing from a public gem that only shares a private one's name on #{host}") do
      published(false)
      serve_from(host, sums: checksums.transform_values { "12" * 32 })

      expect(assess(host)).to(include(license: nil, archived: nil, repository_url: nil, repository_check: "unknowable"))
      expect(WebMock).not_to(have_requested(:get, %r{\Ahttps://rubygems\.org/}))
    end
  end

  it("still reports the host's own latest version, when it holds a newer one back") do
    published(true)
    serve_from("https://gem.coop/", numbers: ["0.9.0", "1.0.0"])

    expect(assess("https://gem.coop/")).to(include(latest_version: "1.0.0", license: "MIT, Ruby"))
  end

  it("finds the repository even when the host dropped the old version that names it") do
    published(true)
    serve_from("https://gem.coop/", numbers: ["1.0.0", "1.1.0"])

    expect(assess("https://gem.coop/")).to(include(archived: true, repository_url: "https://github.com/o/shared_xyz"))
  end

  # A host can hold a public gem's files and its own build of the same name.
  it("takes facts only for the files that match") do
    published(true)
    serve_from("https://gem.coop/", sums: checksums.merge("1.1.0" => "12" * 32))

    expect(assess("https://gem.coop/")).to(include(latest_version: "1.1.0", latest_version_release_date: Time.parse("2026-03-03T03:03:03Z")))
  end

  it("counts the repository check as failed when rubygems.org can't be read, keeping the host's versions") do
    published(true)
    serve_from("https://gem.coop/")
    stub_json("https://rubygems.org/api/v1/versions/shared_xyz.json", {}, status: 503)

    data = nil
    expect { data = assess("https://gem.coop/") }.to(output(/503/).to_stderr)
    expect(data).to(include(repository_check: "failed", latest_version: "1.1.0"))
  end
end
