# frozen_string_literal: true

require "tmpdir"

RSpec.describe(StillActive::DepsDevClient) do
  describe(".advisory_schema_ok?") do
    # Guards against the alpha v3alpha API renaming/dropping `advisoryKeys`, which
    # would degrade every vuln count to 0 and render known-vulnerable packages
    # "clean" (a silent false-negative on a tool that trades on no-false-positives).
    def stub_canary(body)
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/pypi/packages/django/versions/3\.0\.0})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: body.to_json)
    end

    it "is true when the canary package still carries advisoryKeys (schema intact)" do
      stub_canary({"advisoryKeys" => [{"id" => "GHSA-x"}, {"id" => "GHSA-y"}]})
      expect(described_class.advisory_schema_ok?).to(be(true))
    end

    it "is false when the canary comes back with no advisories (field renamed/dropped)" do
      stub_canary({"advisoryKeys" => []})
      expect(described_class.advisory_schema_ok?).to(be(false))
    end

    it "is false when the canary can't be reached (can't confirm the schema)" do
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/pypi/packages/django/versions/3\.0\.0}).to_return(status: 500)
      expect(described_class.advisory_schema_ok?).to(be(false))
    end
  end

  describe(".version_info") do
    it("returns advisory keys and project id for a known gem") do
      VCR.use_cassette("deps_dev_version") do
        result = described_class.version_info(gem_name: "nokogiri", version: "1.19.1")

        expect(result).to(include(
          advisory_keys: an_instance_of(Array),
          project_id: "github.com/sparklemotion/nokogiri"
        ))
      end
    end

    it("extracts the locked version's publishedAt (the cross-ecosystem libyear input)") do
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/pypi/packages/lxml/versions/6\.0\.2})
        .to_return(
          status: 200,
          headers: {"Content-Type" => "application/json"},
          body: {"advisoryKeys" => [], "publishedAt" => "2025-09-22T04:04:12Z"}.to_json
        )
      result = described_class.version_info(gem_name: "lxml", version: "6.0.2", system: :pypi)
      expect(result[:published_at]).to(eq("2025-09-22T04:04:12Z"))
    end

    it("returns the maintainer's deprecation declaration and its message") do
      # npm deprecation is per version and rides in the same response as the
      # advisories and the release date, so this costs no extra request.
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/npm/packages/request/versions/2\.88\.2})
        .to_return(
          status: 200,
          headers: {"Content-Type" => "application/json"},
          body: {"advisoryKeys" => [], "isDeprecated" => true, "deprecatedReason" => "use fetch instead"}.to_json
        )
      result = described_class.version_info(gem_name: "request", version: "2.88.2", system: :npm)

      expect(result[:deprecated]).to(be(true))
      expect(result[:deprecation_reason]).to(eq("use fetch instead"))
    end

    it("reports a healthy package as not deprecated, with no message") do
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/npm/packages/express/versions/5\.2\.1})
        .to_return(
          status: 200,
          headers: {"Content-Type" => "application/json"},
          body: {"advisoryKeys" => [], "isDeprecated" => false, "deprecatedReason" => ""}.to_json
        )
      result = described_class.version_info(gem_name: "express", version: "5.2.1", system: :npm)

      expect(result[:deprecated]).to(be(false))
      expect(result[:deprecation_reason]).to(be_nil)
    end

    it("returns the licences the version endpoint already serves") do
      # The licence rides along in the response we already fetch for advisories and
      # the release date, so surfacing it costs no extra request.
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/npm/packages/express/versions/5\.2\.1})
        .to_return(
          status: 200,
          headers: {"Content-Type" => "application/json"},
          body: {"advisoryKeys" => [], "licenses" => ["MIT"]}.to_json
        )
      result = described_class.version_info(gem_name: "express", version: "5.2.1", system: :npm)
      expect(result[:licenses]).to(eq(["MIT"]))
    end

    it("reports no licences as an empty array, not nil") do
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/npm/packages/nolicence/versions/1\.0\.0})
        .to_return(
          status: 200,
          headers: {"Content-Type" => "application/json"},
          body: {"advisoryKeys" => []}.to_json
        )
      result = described_class.version_info(gem_name: "nolicence", version: "1.0.0", system: :npm)
      expect(result[:licenses]).to(eq([]))
    end

    it("ignores a GitHub funding link (github.com/sponsors/X) as a repository") do
      # deps.dev sometimes returns a SOURCE_REPO of https://github.com/sponsors/<user>
      # (a funding link, not a repo). Parsed as owner/repo it becomes sponsors/<user>,
      # which 404s and renders a blank repo cell. Reserved GitHub paths carry no repo.
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/pypi/packages/rpds-py/versions/1\.0\.0})
        .to_return(
          status: 200,
          headers: {"Content-Type" => "application/json"},
          body: {"advisoryKeys" => [], "links" => [{"label" => "SOURCE_REPO", "url" => "https://github.com/sponsors/Julian"}]}.to_json
        )
      result = described_class.version_info(gem_name: "rpds-py", version: "1.0.0", system: :pypi)
      expect(result[:project_id]).to(be_nil)
    end

    it("returns nil when gem_name is nil") do
      expect(described_class.version_info(gem_name: nil, version: "1.0.0")).to(be_nil)
    end

    # The advisories ride on this response, so a failure must not read as "no
    # advisories": after one retry it raises, and the caller marks them unchecked.
    it("retries once, then raises Unavailable, on a timeout or refused connection") do
      [-> { stub_request(:get, /api\.deps\.dev/).to_timeout }, -> { stub_request(:get, /api\.deps\.dev/).to_raise(Errno::ECONNREFUSED) }].each do |stub|
        WebMock.reset!
        stub.call

        expect { described_class.version_info(gem_name: "nokogiri", version: "1.19.1") }
          .to(raise_error(StillActive::HttpHelper::Unavailable).and(output.to_stderr))
        expect(a_request(:get, /api\.deps\.dev/)).to(have_been_made.twice)
      end
    end

    it("recovers when the retry answers") do
      stub_request(:get, /api\.deps\.dev/).to_return(status: 503).then
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: {"advisoryKeys" => [{"id" => "GHSA-x"}]}.to_json)

      result = nil
      expect { result = described_class.version_info(gem_name: "nokogiri", version: "1.19.1") }.to(output.to_stderr)
      expect(result[:advisory_keys]).to(eq(["GHSA-x"]))
    end

    # deps.dev sends advisoryKeys on every record, [] when empty, so a 200 without
    # it is drift or a garbled answer, not "no advisories".
    it("raises Unavailable for a 200 that isn't a version record") do
      ["{}", "null", "[]", '"x"'].each do |body|
        WebMock.reset!
        stub_request(:get, /api\.deps\.dev/).to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: body)

        expect { described_class.version_info(gem_name: "nokogiri", version: "1.19.1") }
          .to(raise_error(StillActive::HttpHelper::Unavailable).and(output.to_stderr))
      end
    end

    it("returns nil for a 404, which is deps.dev answering that it has no record") do
      stub_request(:get, /api\.deps\.dev/).to_return(status: 404)

      expect(described_class.version_info(gem_name: "private-gem", version: "1.0.0")).to(be_nil)
    end

    describe(".target_frameworks") do
      it("returns the NuGet target framework monikers for a version") do
        stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/nuget/packages/newtonsoft\.json/versions/13\.0\.3:requirements})
          .to_return(
            status: 200,
            headers: {"Content-Type" => "application/json"},
            body: {"nuget" => {"targetFrameworks" => ["net45", "net6.0", "netstandard2.0"]}}.to_json
          )
        expect(described_class.target_frameworks(name: "newtonsoft.json", version: "13.0.3"))
          .to(eq(["net45", "net6.0", "netstandard2.0"]))
      end

      it("returns [] for nil input or an unknown package (404), never raising") do
        expect(described_class.target_frameworks(name: nil, version: "1")).to(eq([]))
        stub_request(:get, /api\.deps\.dev/).to_return(status: 404)
        expect(described_class.target_frameworks(name: "ghost", version: "1")).to(eq([]))
      end
    end

    it("returns nil when version is nil") do
      expect(described_class.version_info(gem_name: "nokogiri", version: nil)).to(be_nil)
    end

    it("queries the rubygems system by default") do
      stub = stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/rubygems/packages/nokogiri/versions/1\.19\.1})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: '{"advisoryKeys":[]}')

      described_class.version_info(gem_name: "nokogiri", version: "1.19.1")
      expect(stub).to(have_been_requested)
    end

    it("queries the given ecosystem's deps.dev system path") do
      stub = stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/npm/packages/express/versions/5\.2\.1})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: '{"advisoryKeys":[]}')

      described_class.version_info(gem_name: "express", version: "5.2.1", system: :npm)
      expect(stub).to(have_been_requested)
    end

    it("percent-encodes a scoped npm name so the path segment stays intact") do
      # The scope slash must stay percent-encoded (%2F) so `core` isn't read as a
      # separate path segment. WebMock/Addressable decodes %40 back to @.
      stub = stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/npm/packages/@babel%2Fcore/versions/7\.0\.0})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: '{"advisoryKeys":[]}')

      described_class.version_info(gem_name: "@babel/core", version: "7.0.0", system: :npm)
      expect(stub).to(have_been_requested)
    end
  end

  describe(".published_file?") do
    let(:checksum) { "ab" * 32 }

    def stub_query(**response)
      stub_request(:get, "https://api.deps.dev/v3alpha/query")
        .with(query: {"hash.type" => "SHA256", "hash.value" => [["ab" * 32].pack("H*")].pack("m0")})
        .to_return(headers: {"Content-Type" => "application/json"}, **response)
    end

    def published(system: "RUBYGEMS", name: "rake", version: "13.0.0")
      {results: [{version: {versionKey: {system: system, name: name, version: version}}}]}.to_json
    end

    def answer = described_class.published_file?(checksum: checksum, name: "rake", version: "13.0.0")

    it("is true when that exact file was published under that name and version") do
      stub_query(body: published)
      expect(answer).to(be(true))
    end

    it("is false for the same file under another name, version or system") do
      [{name: "other"}, {version: "1.0.0"}, {system: "NPM"}].each do |difference|
        stub_query(body: published(**difference))
        expect(answer).to(be(false))
      end
    end

    it("is false when nobody published that file") do
      stub_query(status: 404, body: "no results match query")
      expect(answer).to(be(false))
    end

    it("raises when deps.dev can't answer, which isn't a no") do
      stub_query(status: 503)
      expect { expect { answer }.to(raise_error(StillActive::HttpHelper::Unavailable)) }.to(output(/503/).to_stderr)
    end

    it("asks nothing without a well-formed checksum") do
      [nil, "", "abc", "zz" * 32].each do |bad|
        expect(described_class.published_file?(checksum: bad, name: "rake", version: "13.0.0")).to(be(false))
      end
      expect(WebMock).not_to(have_requested(:get, /api\.deps\.dev/))
    end
  end

  describe(".latest_release_date") do
    def package_body(versions)
      {"versions" => versions}.to_json
    end

    it("returns the default version's publishedAt (the package's freshness signal)") do
      stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/pypi/packages/requests\z}).to_return(
        status: 200,
        headers: {"Content-Type" => "application/json"},
        body: package_body([
          {"versionKey" => {"version" => "2.31.0"}, "isDefault" => false, "publishedAt" => "2023-05-22T15:12:42Z"},
          {"versionKey" => {"version" => "2.32.5"}, "isDefault" => true, "publishedAt" => "2025-08-18T20:46:00Z"}
        ])
      )

      expect(described_class.latest_release_date(name: "requests", system: :pypi)).to(eq("2025-08-18T20:46:00Z"))
    end

    # deps.dev flags both a Go module's deprecation ("Module deprecated: ...",
    # on every version since its go.mod gained the comment) and a retracted
    # version ("Version retracted: ..."). The first must count toward the latest,
    # or a deprecated module's latest is years old; the second must not, like
    # npm's per-version deprecation.
    it("counts a deprecated Go module's versions toward its latest, but not a retracted one, nor npm's") do
      versions = [
        {"versionKey" => {"version" => "v1.5.1"}, "publishedAt" => "2021-03-18T00:00:00Z"},
        {"versionKey" => {"version" => "v1.5.4"}, "isDeprecated" => true, "deprecatedReason" => "Module deprecated: Use x instead.", "isDefault" => true, "publishedAt" => "2024-03-05T00:00:00Z"}
      ]
      stub_request(:get, %r{/systems/go/packages/github\.com%2Fgolang%2Fprotobuf\z})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: package_body(versions))
      stub_request(:get, %r{/systems/npm/packages/left-pad\z})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: package_body(versions.map { it.merge("versionKey" => {"version" => it.dig("versionKey", "version").delete_prefix("v")}) }))

      expect(described_class.default_version_info(name: "github.com/golang/protobuf", system: :go))
        .to(include(version: "v1.5.4", deprecated: true, deprecation_reason: "Module deprecated: Use x instead."))
      expect(described_class.default_version_info(name: "left-pad", system: :npm)[:version]).to(eq("1.5.1"))

      retracted = [versions.first, versions.last.merge("deprecatedReason" => "Version retracted: broken")]
      stub_request(:get, %r{/systems/go/packages/example\.com%2Fwidget\z})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: package_body(retracted))
      expect(described_class.default_version_info(name: "example.com/widget", system: :go)).to(include(version: "v1.5.1", deprecated: false))
    end

    it("queries the rubygems system by default") do
      stub = stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/rubygems/packages/nokogiri\z})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: package_body([]))

      described_class.latest_release_date(name: "nokogiri")
      expect(stub).to(have_been_requested)
    end

    it("prefers the latest stable version even when deps.dev flags an older one as default") do
      # deps.dev's isDefault is not reliably the newest release: cargo/wasi flags
      # 0.7.0 (2019) as default while 0.14.7 (2025) ships. Trusting isDefault reads
      # an active crate as years-stale (a false SA002) and paints a downgrade as an
      # upgrade. The latest STABLE version by version number is the honest latest.
      stub_request(:get, /api\.deps\.dev/).to_return(
        status: 200,
        headers: {"Content-Type" => "application/json"},
        body: package_body([
          {"versionKey" => {"version" => "0.7.0"}, "isDefault" => true, "publishedAt" => "2019-08-29T15:32:47Z"},
          {"versionKey" => {"version" => "0.14.7+wasi-0.2.4"}, "isDefault" => false, "publishedAt" => "2025-09-01T00:00:00Z"}
        ])
      )

      expect(described_class.default_version_info(name: "wasi", system: :cargo))
        .to(include(version: "0.14.7+wasi-0.2.4", published_at: "2025-09-01T00:00:00Z"))
    end

    it("skips a deprecated (yanked) release even when it is the newest by version") do
      # Dropping the reliance on isDefault lost its implicit yanked-version guard,
      # so filter deps.dev's isDeprecated flag explicitly: recommending an upgrade
      # to a pulled release (and using it as the poison-pill "latest" baseline)
      # would be exactly the kind of confident-wrong answer this tool must avoid.
      stub_request(:get, /api\.deps\.dev/).to_return(
        status: 200,
        headers: {"Content-Type" => "application/json"},
        body: package_body([
          {"versionKey" => {"version" => "1.0.0"}, "isDefault" => false, "isDeprecated" => false, "publishedAt" => "2024-01-01T00:00:00Z"},
          {"versionKey" => {"version" => "2.0.0"}, "isDefault" => false, "isDeprecated" => true, "publishedAt" => "2025-01-01T00:00:00Z"}
        ])
      )

      expect(described_class.default_version_info(name: "pkg", system: :cargo)&.dig(:version)).to(eq("1.0.0"))
    end

    it("ignores a prerelease flagged as default, using the latest stable release") do
      # pypi/httpx: deps.dev flags 1.0.0.dev3 as default while the latest stable is
      # 0.28.1; a current 0.28.1 pin must not read as "behind 1.0.0.dev3".
      stub_request(:get, /api\.deps\.dev/).to_return(
        status: 200,
        headers: {"Content-Type" => "application/json"},
        body: package_body([
          {"versionKey" => {"version" => "0.28.1"}, "isDefault" => false, "publishedAt" => "2024-12-06T00:00:00Z"},
          {"versionKey" => {"version" => "1.0.0.dev3"}, "isDefault" => true, "publishedAt" => "2025-01-01T00:00:00Z"}
        ])
      )

      expect(described_class.default_version_info(name: "httpx", system: :pypi)&.dig(:version)).to(eq("0.28.1"))
    end

    it("falls back to the newest publishedAt when every version is a prerelease") do
      # No stable release parses, so the release-driven freshness signal falls back
      # to the newest date rather than reading a prerelease-only package as dormant.
      stub_request(:get, /api\.deps\.dev/).to_return(
        status: 200,
        headers: {"Content-Type" => "application/json"},
        body: package_body([
          {"versionKey" => {"version" => "0.1.0-rc1"}, "isDefault" => false, "publishedAt" => "2024-01-01T00:00:00Z"},
          {"versionKey" => {"version" => "0.2.0-rc1"}, "isDefault" => false, "publishedAt" => "2024-06-01T00:00:00Z"}
        ])
      )

      expect(described_class.latest_release_date(name: "all-pre", system: :cargo)).to(eq("2024-06-01T00:00:00Z"))
    end

    it("returns nil when name is nil") do
      expect(described_class.latest_release_date(name: nil)).to(be_nil)
    end

    it("returns nil when the package is unknown (404 -> no body)") do
      stub_request(:get, /api\.deps\.dev/).to_return(status: 404)

      expect(described_class.latest_release_date(name: "does-not-exist", system: :npm)).to(be_nil)
    end

    it("returns nil when the package has no versions") do
      stub_request(:get, /api\.deps\.dev/).to_return(
        status: 200, headers: {"Content-Type" => "application/json"}, body: package_body([])
      )

      expect(described_class.latest_release_date(name: "empty", system: :npm)).to(be_nil)
    end
  end

  # The index-freshness question: when did deps.dev last ingest anything for this
  # package, prereleases and pseudo-versions included.
  describe(".newest_publish_date") do
    let(:url) { %r{api\.deps\.dev/v3alpha/systems/go/packages/cloud\.google\.com%2Fgo%2Fstorage\z} }

    def body(versions) = {"versions" => versions}.to_json

    it("returns the newest publishedAt across every version") do
      stub_request(:get, url).to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: body([
        {"versionKey" => {"version" => "v1.50.0"}, "publishedAt" => "2026-09-01T00:00:00Z"},
        {"versionKey" => {"version" => "v1.50.1-0.20260920000000-abcdef"}, "publishedAt" => "2026-09-20T00:00:00Z"},
        {"versionKey" => {"version" => "v1.0.0"}}
      ]))

      expect(described_class.newest_publish_date(name: "cloud.google.com/go/storage", system: :go)).to(eq("2026-09-20T00:00:00Z"))
    end

    it("retries once, then raises Unavailable, when deps.dev can't answer") do
      stub_request(:get, url).to_return(status: 503)

      expect { described_class.newest_publish_date(name: "cloud.google.com/go/storage", system: :go) }
        .to(raise_error(StillActive::HttpHelper::Unavailable).and(output.to_stderr))
      expect(a_request(:get, url)).to(have_been_made.twice)
    end
  end

  # One versionbatch request before the fan-out instead of a GET per version.
  # Only a positive, well-formed record is taken from it; anything else falls back
  # to the per-version GET, so the batch can save requests but never change an answer.
  # One versionbatch request before the fan-out instead of a GET per version.
  # Only a positive, well-formed record is taken from it, and only from a batch
  # whose advisory canary came back with its advisories; anything else falls back
  # to the per-version GET, so the batch can save requests but never change an answer.
  describe(".prefetch_versions") do
    after { described_class.clear_prefetch }

    let(:batch_url) { "https://api.deps.dev/v3alpha/versionbatch" }
    let(:canary) { entry("PYPI", "django", "3.0.0", {"advisoryKeys" => [{"id" => "GHSA-canary"}]}) }

    # canary: the entry for the advisory canary every batch carries; nil leaves it out.
    def batch_response(entries, page_token: nil, canary: self.canary)
      {status: 200, headers: {"Content-Type" => "application/json"},
       body: {"responses" => entries + [canary].compact, "nextPageToken" => page_token}.compact.to_json}
    end

    def entry(system, name, version, record)
      {"request" => {"versionKey" => {"system" => system, "name" => name, "version" => version}}}.merge(record ? {"version" => record} : {})
    end

    def stub_get(name) = stub_request(:get, %r{api\.deps\.dev/v3alpha/systems/npm/packages/#{name}/versions/1\.0\.0})
      .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: {"advisoryKeys" => [{"id" => "GHSA-live"}]}.to_json)

    it("serves version_info from one batch request, which carries the advisory canary") do
      stub_request(:post, batch_url)
        .with(body: {requests: [{versionKey: {system: "NPM", name: "express", version: "5.1.0"}}, {versionKey: {system: "PYPI", name: "django", version: "3.0.0"}}]}.to_json)
        .to_return(batch_response([entry("NPM", "express", "5.1.0", {"advisoryKeys" => [{"id" => "GHSA-x"}]})]))

      described_class.prefetch_versions([[:npm, "express", "5.1.0"]])

      expect(described_class.version_info(gem_name: "express", version: "5.1.0", system: :npm)[:advisory_keys]).to(eq(["GHSA-x"]))
      expect(a_request(:get, /api\.deps\.dev/)).not_to(have_been_made)
    end

    # The canary guards the batch endpoint itself: if it comes back empty there,
    # the batch's zeros can't be trusted, whatever the GET canary says.
    it("discards the whole batch when its canary comes back without advisories, or not at all") do
      get = stub_get("a")
      [entry("PYPI", "django", "3.0.0", {"advisoryKeys" => []}), nil].each do |bad_canary|
        described_class.clear_prefetch
        WebMock.reset_executed_requests!
        stub_request(:post, batch_url).to_return(batch_response([entry("NPM", "a", "1.0.0", {"advisoryKeys" => []})], canary: bad_canary))

        expect { described_class.prefetch_versions([[:npm, "a", "1.0.0"]]) }.to(output(/canary without advisories/).to_stderr)

        expect(described_class.version_info(gem_name: "a", version: "1.0.0", system: :npm)[:advisory_keys]).to(eq(["GHSA-live"]))
        expect(get).to(have_been_requested.once)
      end
    end

    it("falls back to the per-version GET for a missing or malformed record, or a failed batch") do
      stub_request(:post, batch_url).to_return(batch_response([
        entry("NPM", "gone", "1.0.0", nil),
        entry("NPM", "odd", "1.0.0", {"no" => "advisoryKeys"})
      ]))
      gone = stub_get("gone")
      odd = stub_get("odd")

      described_class.prefetch_versions([[:npm, "gone", "1.0.0"], [:npm, "odd", "1.0.0"]])
      described_class.version_info(gem_name: "gone", version: "1.0.0", system: :npm)
      described_class.version_info(gem_name: "odd", version: "1.0.0", system: :npm)
      expect([gone, odd]).to(all(have_been_requested.once))

      described_class.clear_prefetch
      stub_request(:post, batch_url).to_return(status: 503)
      expect { described_class.prefetch_versions([[:npm, "gone", "1.0.0"]]) }.to(output.to_stderr)
      described_class.version_info(gem_name: "gone", version: "1.0.0", system: :npm)
      expect(gone).to(have_been_requested.twice)
    end

    it("follows the batch's page token, checking the canary across every page") do
      stub_request(:post, batch_url).with { |req| !JSON.parse(req.body).key?("pageToken") }
        .to_return(batch_response([entry("NPM", "a", "1.0.0", {"advisoryKeys" => []})], page_token: "p2", canary: nil))
      stub_request(:post, batch_url).with { |req| JSON.parse(req.body)["pageToken"] == "p2" }
        .to_return(batch_response([entry("NPM", "b", "1.0.0", {"advisoryKeys" => [{"id" => "GHSA-b"}]})]))

      described_class.prefetch_versions([[:npm, "a", "1.0.0"], [:npm, "b", "1.0.0"]])

      expect(described_class.version_info(gem_name: "b", version: "1.0.0", system: :npm)[:advisory_keys]).to(eq(["GHSA-b"]))
      expect(a_request(:get, /api\.deps\.dev/)).not_to(have_been_made)
    end

    it("gives up on a batch whose pages never end, and uses none of it") do
      stub_const("StillActive::DepsDevClient::MAX_BATCH_PAGES", 3)
      stub_request(:post, batch_url).to_return(batch_response([entry("NPM", "a", "1.0.0", {"advisoryKeys" => []})], page_token: "again"))
      get = stub_get("a")

      expect { described_class.prefetch_versions([[:npm, "a", "1.0.0"]]) }.to(output(/pages/).to_stderr)
      described_class.version_info(gem_name: "a", version: "1.0.0", system: :npm)

      expect(a_request(:post, batch_url)).to(have_been_made.times(3))
      expect(get).to(have_been_requested)
    end

    it("splits more versions than one batch takes") do
      stub_const("StillActive::DepsDevClient::BATCH_LIMIT", 2)
      stub_request(:post, batch_url).to_return(batch_response([]))

      described_class.prefetch_versions([[:npm, "a", "1"], [:npm, "b", "1"], [:npm, "c", "1"]])

      expect(a_request(:post, batch_url)).to(have_been_made.twice)
    end

    it("doesn't serve a caller that skips the cache (a canary) from the prefetched table") do
      stub_request(:post, batch_url).to_return(batch_response([]))
      live = stub_request(:get, %r{/packages/django/versions/3\.0\.0\z})
        .to_return(status: 200, headers: {"Content-Type" => "application/json"}, body: {"advisoryKeys" => [{"id" => "A"}]}.to_json)

      described_class.prefetch_versions([[:pypi, "django", "3.0.0"]])

      expect(described_class.version_info(gem_name: "django", version: "3.0.0", system: :pypi, cache: false)[:advisory_keys]).to(eq(["A"]))
      expect(live).to(have_been_requested)
    end

    it("never lets a prefetch error abort the audit") do
      allow(StillActive::HttpHelper).to(receive(:post_json).and_raise(NoMethodError, "boom"))

      expect { described_class.prefetch_versions([[:npm, "a", "1"]]) }.to(output(/prefetch failed/).to_stderr)
    end

    describe("with the disk cache on") do
      around do |example|
        Dir.mktmpdir do |dir|
          previous = ENV["XDG_CACHE_HOME"]
          ENV["XDG_CACHE_HOME"] = dir
          example.run
        ensure
          ENV["XDG_CACHE_HOME"] = previous
        end
      end

      before do
        StillActive.config.http_cache = true
        allow(StillActive::HttpCache).to(receive(:ttl).and_call_original)
      end

      it("writes a trusted batch's records under their GET key, so a later lookup needs neither") do
        stub_request(:post, batch_url).to_return(batch_response([entry("NPM", "a", "1.0.0", {"advisoryKeys" => [{"id" => "GHSA-a"}]})]))
        described_class.prefetch_versions([[:npm, "a", "1.0.0"]])
        described_class.clear_prefetch

        expect(described_class.version_info(gem_name: "a", version: "1.0.0", system: :npm)[:advisory_keys]).to(eq(["GHSA-a"]))
        expect(a_request(:get, /api\.deps\.dev/)).not_to(have_been_made)
      end

      it("writes nothing from a batch whose canary failed") do
        stub_request(:post, batch_url).to_return(batch_response([entry("NPM", "a", "1.0.0", {"advisoryKeys" => []})], canary: nil))
        get = stub_get("a")
        expect { described_class.prefetch_versions([[:npm, "a", "1.0.0"]]) }.to(output(/canary without advisories/).to_stderr)
        described_class.clear_prefetch

        described_class.version_info(gem_name: "a", version: "1.0.0", system: :npm)

        expect(get).to(have_been_requested)
      end
    end
  end

  describe(".advisory_detail") do
    it("returns advisory details for a known advisory") do
      body = {
        "advisoryKey" => {"id" => "GHSA-test-1234"},
        "url" => "https://github.com/advisories/GHSA-test-1234",
        "title" => "Test vulnerability",
        "aliases" => ["CVE-2024-1234"],
        "cvss3Score" => 9.8,
        "cvss3Vector" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
      }
      stub_request(:get, %r{api\.deps\.dev/v3alpha/advisories/}).to_return(
        status: 200, body: body.to_json, headers: {"Content-Type" => "application/json"}
      )

      result = described_class.advisory_detail(advisory_id: "GHSA-test-1234")
      expect(result).to(include(
        id: "GHSA-test-1234",
        title: "Test vulnerability",
        cvss3_score: 9.8,
        aliases: ["CVE-2024-1234"],
        source: "deps.dev"
      ))
    end

    it("surfaces deps.dev's real string-array aliases (the live v3alpha API returns [\"CVE-...\"], not objects)") do
      # Verified against api.deps.dev: aliases is an array of bare id strings. The
      # previous object-shape stubs never matched reality, so every CVE alias was
      # silently dropped and findings arrived with an empty aliases list.
      body = {
        "advisoryKey" => {"id" => "GHSA-real-shape"},
        "aliases" => ["CVE-2026-54906", "GHSA-xj5v-6v4g-jfw6"]
      }
      stub_request(:get, %r{api\.deps\.dev/v3alpha/advisories/}).to_return(
        status: 200, body: body.to_json, headers: {"Content-Type" => "application/json"}
      )

      expect(described_class.advisory_detail(advisory_id: "GHSA-real-shape")[:aliases])
        .to(eq(["CVE-2026-54906", "GHSA-xj5v-6v4g-jfw6"]))
    end

    it("still tolerates the legacy object shape defensively (alpha API could regress)") do
      body = {
        "advisoryKey" => {"id" => "GHSA-nullalias"},
        "aliases" => [{"id" => "CVE-2024-9"}, {"foo" => "bar"}, {}, "CVE-2024-10"]
      }
      stub_request(:get, %r{api\.deps\.dev/v3alpha/advisories/}).to_return(
        status: 200, body: body.to_json, headers: {"Content-Type" => "application/json"}
      )

      expect(described_class.advisory_detail(advisory_id: "GHSA-nullalias")[:aliases]).to(eq(["CVE-2024-9", "CVE-2024-10"]))
    end

    it("extracts cvss2_score when present") do
      body = {
        "advisoryKey" => {"id" => "GHSA-old-vuln"},
        "url" => "https://github.com/advisories/GHSA-old-vuln",
        "title" => "Old vulnerability",
        "aliases" => [],
        "cvss3Score" => nil,
        "cvss3Vector" => nil,
        "cvss2Score" => 7.5
      }
      stub_request(:get, %r{api\.deps\.dev/v3alpha/advisories/}).to_return(
        status: 200, body: body.to_json, headers: {"Content-Type" => "application/json"}
      )

      result = described_class.advisory_detail(advisory_id: "GHSA-old-vuln")
      expect(result).to(include(cvss3_score: nil, cvss2_score: 7.5))
    end

    it("returns nil when advisory_id is nil") do
      expect(described_class.advisory_detail(advisory_id: nil)).to(be_nil)
    end

    it("returns nil on timeout") do
      stub_request(:get, /api\.deps\.dev/).to_timeout
      expect(described_class.advisory_detail(advisory_id: "GHSA-test")).to(be_nil)
    end
  end

  describe(".project_scorecard") do
    it("returns score and date for a known project") do
      VCR.use_cassette("deps_dev_project") do
        result = described_class.project_scorecard(project_id: "github.com/sparklemotion/nokogiri")

        expect(result).to(include(
          score: a_value > 0,
          date: a_string_matching(/\d{4}-\d{2}-\d{2}/)
        ))
      end
    end

    it("returns nil when project_id is nil") do
      expect(described_class.project_scorecard(project_id: nil)).to(be_nil)
    end

    it("does not ask deps.dev about a host it cannot index") do
      # deps.dev answers 400 "invalid project key" for anything but these three
      # hosts; golang.org/x/* all link to go.googlesource.com, so every Go SBOM
      # warned on every x/ module.
      ["go.googlesource.com/sys", "gitlab.gnome.org/GNOME/glib", "codeberg.org/forgejo/forgejo"].each do |project_id|
        expect(described_class.project_scorecard(project_id: project_id)).to(be_nil)
      end
      expect(a_request(:get, /api\.deps\.dev/)).not_to(have_been_made)
    end

    it("asks deps.dev about gitlab.com and bitbucket.org projects") do
      stub_request(:get, /api\.deps\.dev/).to_return(
        headers: {"Content-Type" => "application/json"},
        body: {scorecard: {overallScore: 6.0, date: "2026-01-02", checks: []}}.to_json
      )

      expect(described_class.project_scorecard(project_id: "gitlab.com/gitlab-org/gitlab")).to(include(score: 6.0))
      expect(described_class.project_scorecard(project_id: "bitbucket.org/atlassian/python-bitbucket")).to(include(score: 6.0))
    end

    it("returns nil on timeout") do
      stub_request(:get, /api\.deps\.dev/).to_timeout

      expect(described_class.project_scorecard(project_id: "github.com/sparklemotion/nokogiri")).to(be_nil)
    end

    it("extracts the OpenSSF 'Maintained' sub-check score") do
      stub_request(:get, /api\.deps\.dev/).to_return(
        status: 200,
        headers: {"Content-Type" => "application/json"},
        body: {
          scorecard: {
            overallScore: 7.5,
            date: "2026-01-02",
            checks: [
              {name: "Code-Review", score: 8},
              {name: "Maintained", score: 10}
            ]
          }
        }.to_json
      )

      result = described_class.project_scorecard(project_id: "github.com/some/repo")

      expect(result).to(include(score: 7.5, maintained: 10))
    end

    it("reports a nil 'Maintained' score when the check is absent") do
      stub_request(:get, /api\.deps\.dev/).to_return(
        status: 200,
        headers: {"Content-Type" => "application/json"},
        body: {scorecard: {overallScore: 6.0, date: "2026-01-02", checks: []}}.to_json
      )

      expect(described_class.project_scorecard(project_id: "github.com/some/repo")).to(include(maintained: nil))
    end

    it("degrades to a nil 'Maintained' score on a malformed checks payload (does not crash the gem)") do
      stub_request(:get, /api\.deps\.dev/).to_return(
        status: 200,
        headers: {"Content-Type" => "application/json"},
        # A non-array `checks` is a contract violation; it must not raise and
        # vanish the gem from the whole audit via the per-gem rescue.
        body: {scorecard: {overallScore: 6.0, date: "2026-01-02", checks: {"Maintained" => 10}}}.to_json
      )

      expect(described_class.project_scorecard(project_id: "github.com/some/repo")).to(include(maintained: nil))
    end
  end

  describe("#extract_project_id (SOURCE_REPO URL parsing)") do
    def project_id(url)
      described_class.send(:extract_project_id, {"links" => [{"label" => "SOURCE_REPO", "url" => url}]})
    end

    it("keeps the full path for a GitLab subgroup project") do
      expect(project_id("https://gitlab.com/group/subgroup/project")).to(eq("gitlab.com/group/subgroup/project"))
    end

    it("keeps deeply nested GitLab subgroups") do
      expect(project_id("https://gitlab.com/a/b/c/project")).to(eq("gitlab.com/a/b/c/project"))
    end

    it("strips GitLab's /-/ tree suffix but keeps the subgroup path") do
      expect(project_id("https://gitlab.com/group/sub/project/-/tree/main")).to(eq("gitlab.com/group/sub/project"))
    end

    it("keeps a plain two-level GitLab project") do
      expect(project_id("https://gitlab.com/owner/project")).to(eq("gitlab.com/owner/project"))
    end

    it("keeps owner/repo for GitHub") do
      expect(project_id("https://github.com/rails/rails")).to(eq("github.com/rails/rails"))
    end

    it("strips GitHub tree/blob extras") do
      expect(project_id("https://github.com/rails/rails/tree/v7.1.0")).to(eq("github.com/rails/rails"))
    end

    it("lowercases the host and drops www., so the key is one deps.dev accepts") do
      # deps.dev 400s `GitHub.com/rails/rails`; the scorecard guard also matches the
      # host exactly, so an unnormalized host would skip a lookup that works.
      expect(project_id("https://GitHub.com/rails/rails")).to(eq("github.com/rails/rails"))
      expect(project_id("https://www.github.com/rails/rails")).to(eq("github.com/rails/rails"))
    end

    # A fragment or query in the link would otherwise end up in the repository
    # name, which Octokit rejects outright.
    it("drops a fragment or query from the repository link") do
      expect(project_id("git+https://github.com/foo/bar.git#main")).to(eq("github.com/foo/bar"))
      expect(project_id("https://github.com/foo/bar#readme")).to(eq("github.com/foo/bar"))
      expect(project_id("https://github.com/foo/bar?tab=x")).to(eq("github.com/foo/bar"))
    end

    it("strips a trailing slash and .git suffix") do
      expect(project_id("https://github.com/rails/rails/")).to(eq("github.com/rails/rails"))
      expect(project_id("https://github.com/rails/rails.git")).to(eq("github.com/rails/rails"))
    end

    it("normalizes a git:// scheme URL (deps.dev returns these for many npm packages)") do
      # Left unstripped, `git://github.com/gruntjs/grunt.git` mis-parses to
      # `git:/github.com/gruntjs`, which then 400s the deps.dev projects lookup (noise)
      # and drops the repo signals. Normalizing recovers the clean id and the data.
      expect(project_id("git://github.com/gruntjs/grunt.git")).to(eq("github.com/gruntjs/grunt"))
    end

    it("normalizes git+https and git+ssh scheme URLs") do
      expect(project_id("git+https://github.com/owner/repo.git")).to(eq("github.com/owner/repo"))
      expect(project_id("git+ssh://git@github.com/owner/repo.git")).to(eq("github.com/owner/repo"))
    end

    it("strips ssh userinfo before the host") do
      expect(project_id("ssh://git@github.com/owner/repo.git")).to(eq("github.com/owner/repo"))
    end

    it("handles the scp-style git remote (host:owner/repo), but not a port") do
      expect(project_id("git@github.com:owner/repo.git")).to(eq("github.com/owner/repo"))
      expect(project_id("git+ssh://git@github.com:owner/repo.git")).to(eq("github.com/owner/repo"))
      # a real port after the host is not a path separator
      expect(project_id("https://gitlab.example.com:8443/group/project")).to(eq("gitlab.example.com:8443/group/project"))
    end

    it("returns nil when there is no SOURCE_REPO link") do
      expect(described_class.send(:extract_project_id, {"links" => []})).to(be_nil)
    end
  end
end
