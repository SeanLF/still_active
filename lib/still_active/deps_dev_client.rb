# frozen_string_literal: true

require_relative "helpers/http_helper"
require_relative "helpers/version_helper"
require_relative "helpers/http_cache"

module StillActive
  module DepsDevClient
    extend self

    BASE_URI = URI("https://api.deps.dev/")

    # A known-vulnerable package used to canary the `advisoryKeys` schema. deps.dev
    # is an explicitly ALPHA API (v3alpha), and every cross-ecosystem vulnerability
    # count flows through the `advisoryKeys` field with a field-level degrade to
    # `[]` -- so a rename or drop of that field would silently turn every count to
    # 0 and read a known-vulnerable package as clean (exit 0). django 3.0.0 carries
    # 30+ permanent advisories; if the canary returns none, the schema drifted.
    ADVISORY_CANARY = {system: "pypi", name: "django", version: "3.0.0"}.freeze

    # Is deps.dev still returning advisories in the shape we parse? False when the
    # canary comes back empty (schema drift) or unreachable (can't confirm). The
    # caller warns loudly rather than presenting a possibly-understated "all clear".
    def advisory_schema_ok?
      info = version_info(gem_name: ADVISORY_CANARY[:name], version: ADVISORY_CANARY[:version], system: ADVISORY_CANARY[:system], cache: false)
      !(info.nil? || info[:advisory_keys].empty?)
    rescue HttpHelper::Unavailable
      false
    end

    # `system` is the deps.dev package system, lowercased: rubygems, npm, pypi,
    # cargo, go, maven, nuget. It matches the ecosystem symbol SbomReader emits,
    # so a cross-ecosystem caller threads it straight through. nil when deps.dev
    # has no record (a 404: an unknown system, a private package, a yanked
    # version). This response carries the advisories, so a failure to answer is
    # NOT nil: it is retried once, then raises HttpHelper::Unavailable, and the
    # caller reports the advisories unchecked rather than clean.
    def version_info(gem_name:, version:, system: :rubygems, cache: true)
      return if gem_name.nil? || version.nil?

      path = version_path(system, gem_name, version)
      # A caller that skips the cache (a canary) skips the prefetched table too.
      body = (cache && @prefetched&.[](path)) || begin
        version_record(path, cache: cache)
      rescue HttpHelper::Unavailable
        version_record(path, cache: cache)
      end
      return if body.nil?

      {
        advisory_keys: body.dig("advisoryKeys")&.map { |a| a["id"] } || [],
        project_id: extract_project_id(body),
        # The locked version's release date -- the cross-ecosystem libyear input
        # (paired with the package's latest-release date). Already in this response,
        # so no extra fetch; nil when the feed omits it.
        published_at: body["publishedAt"],
        # The pinned version's SPDX licences, the same array shape RubyGems serves
        # (verified across npm, pypi, cargo, go and maven). Also already in this
        # response, so licence parity with the native path costs no extra request.
        # Always an array, so a caller can't mistake "no licence declared" for a
        # failed lookup.
        licenses: body["licenses"] || [],
        # The maintainer's own deprecation declaration, and the message they left
        # with it (often naming the replacement: left-pad's reads "use
        # String.prototype.padStart()"). This is a declared fact from the registry,
        # not a heuristic inferred from dates, and it rides in the same response as
        # the advisories and the release date, so it costs no extra request.
        # Populated for npm today; other ecosystems mostly lack a deprecation
        # mechanism, and any deps.dev later fills in lights up with no code change.
        deprecated: body["isDeprecated"] == true,
        deprecation_reason: presence(body["deprecatedReason"])
      }
    end

    # The most versions one versionbatch request takes (deps.dev rejects more).
    BATCH_LIMIT = 5000
    # deps.dev pages a batch 100 records at a time, so 5000 keys take 50 pages;
    # past this, the pagination is broken and the batch is abandoned, not trusted.
    MAX_BATCH_PAGES = 60

    # Fetches the version records for [system, name, version] keys in batches of
    # BATCH_LIMIT, before a fan-out, so version_info answers from memory instead of
    # a GET per version. Only a well-formed record is kept. A key the batch left
    # out, a malformed record, or a failed batch is simply not prefetched, and
    # version_info fetches it itself as before: the batch saves requests but never
    # decides an answer, so a partial failure can't pass for "no record". Each
    # record also goes into the disk cache under its GET's key. Run-scoped: pair
    # with clear_prefetch.
    def prefetch_versions(keys)
      @prefetched = {}
      keys.uniq.each_slice(BATCH_LIMIT) { prefetch_batch(it) }
    rescue => e
      # An optimisation must never abort the audit: whatever didn't prefetch is
      # fetched per version as before.
      warn("warning: deps.dev batch prefetch failed: #{e.class} (#{e.message}); looking versions up one at a time")
    end

    def clear_prefetch
      @prefetched = nil
    end

    # Whether the public registry published this exact file as this name and
    # version. A mirror serves the registry's own files, while a private package
    # that only shares a public one's name has a different checksum. Only the
    # checksum is sent. Raises HttpHelper::Unavailable when deps.dev can't answer.
    def published_file?(checksum:, name:, version:, system: :rubygems)
      return false unless checksum.to_s.match?(/\A\h{64}\z/)

      digest = [[checksum].pack("H*")].pack("m0")
      body = HttpHelper.get_json(BASE_URI, "/v3alpha/query", params: {"hash.type" => "SHA256", "hash.value" => digest}, strict: true)
      published = {"system" => system.to_s.upcase, "name" => name, "version" => version}
      Array(body&.dig("results")).any? { it.dig("version", "versionKey") == published }
    end

    # The package's default version and its release date: { version:,
    # published_at: }, or nil. deps.dev's default version is the latest stable;
    # when none is flagged (all pre-release), the newest publishedAt stands in so
    # a still-active package isn't mis-read as dormant. The version is exposed (not
    # just the date) so a caller can recover the package's repo link from it when
    # an exact locked version isn't indexed (yanked/normalization mismatch).
    def default_version_info(name:, system: :rubygems, strict: false)
      return if name.nil?

      path = "/v3alpha/systems/#{encode(system)}/packages/#{encode(name)}"
      # strict: a failure raises HttpHelper::Unavailable instead of reading as a 404.
      body = HttpHelper.get_json(BASE_URI, path, strict: strict)
      return if body.nil?

      versions = body["versions"]
      return unless versions.is_a?(Array) && !versions.empty?

      # deps.dev's `isDefault` is NOT reliably the latest release: cargo/wasi flags
      # 0.7.0 (2019) while 0.14.7 (2025) ships, and pypi/httpx flags a 1.0.0.dev3
      # prerelease over the 0.28.1 stable. Trusting it reads an active package as
      # years-stale (a false SA002 "abandoned") and paints a downgrade as an
      # upgrade. So rank by version and take the newest STABLE release; fall back to
      # isDefault, then newest-by-date, only when no stable version parses (a
      # genuinely prerelease-only package still reads active, not dormant).
      entry = latest_stable_version(versions, system: system) ||
        versions.find { |v| v.is_a?(Hash) && v["isDefault"] } ||
        newest_version(versions, system: system)
      return if entry.nil?

      {
        version: entry.dig("versionKey", "version"),
        published_at: entry["publishedAt"],
        # The latest version's own deprecation, from the listing already fetched.
        deprecated: entry["isDeprecated"] == true,
        deprecation_reason: presence(entry["deprecatedReason"])
      }
    end

    # A Go module's deprecation, as deps.dev words it: `// Deprecated:` in the
    # latest go.mod, which covers every version. deps.dev uses the same flag for
    # a retracted version ("Version retracted: ..."), which covers only that one.
    MODULE_DEPRECATED = "Module deprecated:"

    def module_deprecation?(reason) = reason.to_s.start_with?(MODULE_DEPRECATED)

    # The newest publishedAt across every version, prereleases and pseudo-versions
    # included: when deps.dev last ingested anything for this package, which is the
    # index-freshness question, not "what is the latest release". nil when no
    # version carries a date or the package isn't indexed; raises
    # HttpHelper::Unavailable when deps.dev can't answer, after one retry.
    def newest_publish_date(name:, system:)
      path = "/v3alpha/systems/#{encode(system)}/packages/#{encode(name)}"
      # A canary: it has to see deps.dev as it is now, so never from the cache.
      body = begin
        HttpHelper.get_json(BASE_URI, path, strict: true, cache: false)
      rescue HttpHelper::Unavailable
        HttpHelper.get_json(BASE_URI, path, strict: true, cache: false)
      end
      Array(body.is_a?(Hash) ? body["versions"] : nil).filter_map { it["publishedAt"] if it.is_a?(Hash) && it["publishedAt"].is_a?(String) }.max
    end

    # The newest non-prerelease version by version number (not publishedAt: a
    # backported patch on an old line can post-date the latest major). nil when no
    # version parses as a stable release.
    def latest_stable_version(versions, system: :rubygems)
      versions
        .filter_map do |v|
          next unless v.is_a?(Hash) && !superseded?(v, system)

          gem_version = VersionHelper.comparable(v.dig("versionKey", "version"))
          [gem_version, v] if gem_version && !gem_version.prerelease?
        end
        .max_by(&:first)
        &.last
    end

    # The package's most recent release date (ISO8601 string), or nil. This is
    # the cross-ecosystem freshness signal, and deps.dev's publishedAt is more
    # reliable than ecosyste.ms's latest_release_published_at, which can lag badly
    # (mpmath: 2023 vs 2026).
    def latest_release_date(name:, system: :rubygems)
      default_version_info(name: name, system: system)&.dig(:published_at)
    end

    # The only hosts deps.dev keys projects under; any other answers 400 "invalid
    # project key" (go.googlesource.com, self-hosted GitLab, Codeberg), so asking is
    # a guaranteed warning with nothing to gain.
    PROJECT_HOSTS = ["github.com", "gitlab.com", "bitbucket.org"].freeze

    def project_scorecard(project_id:)
      return unless PROJECT_HOSTS.include?(project_id.to_s.split("/").first)

      path = "/v3alpha/projects/#{encode(project_id)}"
      body = HttpHelper.get_json(BASE_URI, path)
      return if body.nil?

      scorecard = body["scorecard"]
      return if scorecard.nil?

      {
        score: scorecard["overallScore"],
        date: scorecard["date"],
        # The "Maintained" sub-check (0-10) scores recent commit and issue
        # activity directly -- still_active's core question -- so we surface it
        # alongside the aggregate. nil when the check is absent (never 0, which
        # would read as "unmaintained" rather than "not measured").
        maintained: maintained_check_score(scorecard)
      }
    end

    # The NuGet target framework monikers a version declares (net6.0, net45,
    # netstandard2.0, ...), or [] when unknown. On the NuGet-specific
    # `:requirements` endpoint, not the version endpoint. The language-runtime
    # ceiling (SA009) reads these to detect a package that targets only EOL .NET
    # runtimes. Degrades to [] on 404/failure, never raising.
    def target_frameworks(name:, version:)
      return [] if name.nil? || version.nil?

      path = "/v3alpha/systems/nuget/packages/#{encode(name)}/versions/#{encode(version)}:requirements"
      body = HttpHelper.get_json(BASE_URI, path)
      return [] if body.nil?

      Array(body.dig("nuget", "targetFrameworks")).grep(String)
    end

    def advisory_detail(advisory_id:)
      return if advisory_id.nil?

      path = "/v3alpha/advisories/#{encode(advisory_id)}"
      body = HttpHelper.get_json(BASE_URI, path)
      return if body.nil?

      {
        id: body.dig("advisoryKey", "id"),
        url: body["url"],
        title: body["title"],
        # deps.dev's v3alpha returns aliases as bare id strings (["CVE-..."]);
        # tolerate the legacy object shape ({"id":...}) too since it's an alpha API.
        aliases: Array(body["aliases"]).filter_map { |a| normalize_alias(a) },
        cvss3_score: body["cvss3Score"],
        cvss3_vector: body["cvss3Vector"],
        cvss2_score: body["cvss2Score"],
        source: "deps.dev"
      }
    end

    private

    # A version not to count as the latest: deprecated on its own (npm's one bad
    # release, a retracted Go version). A Go module's deprecation covers every
    # version since, so skipping those would make a years-old one the latest.
    def superseded?(version, system)
      version["isDeprecated"] == true && !(system.to_sym == :go && module_deprecation?(version["deprecatedReason"]))
    end

    def version_path(system, name, version)
      "/v3alpha/systems/#{encode(system)}/packages/#{encode(name)}/versions/#{encode(version)}"
    end

    # Each batch carries the advisory canary, and its records are used (and
    # cached) only if the canary comes back with its advisories: the GET canary
    # in SourceHealth can't vouch for this endpoint, and a batch that silently
    # zeroed advisoryKeys would otherwise read every dependency clean. Every page
    # is collected before that check, since the canary can land on any of them.
    def prefetch_batch(keys)
      canary = [ADVISORY_CANARY[:system], ADVISORY_CANARY[:name], ADVISORY_CANARY[:version]]
      requests = (keys + [canary]).uniq.map { |system, name, version| {versionKey: {system: system.to_s.upcase, name: name, version: version}} }
      records = {}
      page_token = nil
      MAX_BATCH_PAGES.times do
        body = HttpHelper.post_json(BASE_URI, "/v3alpha/versionbatch", body: JSON.generate({requests: requests, pageToken: page_token}.compact))
        return unless body.is_a?(Hash)

        Array(body["responses"]).each { |response| batch_record(response)&.then { |path, record| records[path] = record } }
        page_token = body["nextPageToken"]
        return accept_batch(records) if page_token.nil? || page_token.to_s.empty?
      end
      warn("warning: deps.dev's version batch ran past #{MAX_BATCH_PAGES} pages; looking those versions up one at a time")
    end

    # [path, record] for a well-formed record in a batch response, or nil.
    def batch_record(response)
      key = response.is_a?(Hash) && response.dig("request", "versionKey")
      record = response.is_a?(Hash) && response["version"]
      return unless key.is_a?(Hash) && record.is_a?(Hash) && version_record?(record)

      [version_path(key["system"].to_s.downcase, key["name"], key["version"]), record]
    end

    def accept_batch(records)
      canary = records[version_path(ADVISORY_CANARY[:system], ADVISORY_CANARY[:name], ADVISORY_CANARY[:version])]
      unless canary && !canary["advisoryKeys"].empty?
        warn("warning: deps.dev's version batch returned its advisory canary without advisories; looking those versions up one at a time")
        return
      end

      records.each do |path, record|
        @prefetched[path] = record
        uri = BASE_URI.dup.tap { it.path = path }
        HttpCache.write(HttpCache.key("GET", uri), record) if HttpCache.ttl(uri, {})
      end
    end

    # deps.dev sends `advisoryKeys` on every version record, as [] when there are
    # none (verified 2026-09-24). A record without it is schema drift or a garbled
    # answer, and reading it as "no advisories" is the silent zero the canary
    # guards against, so it counts as no answer, per dependency.
    def version_record(path, cache: true)
      body = HttpHelper.get_json(BASE_URI, path, strict: true, cache: cache, cache_if: method(:version_record?))
      return body if body.nil? || version_record?(body)

      warn("warning: api.deps.dev#{path} returned a version record with no advisoryKeys list; the API may have changed")
      raise HttpHelper::Unavailable, path
    end

    def version_record?(body)
      body.is_a?(Hash) && body["advisoryKeys"].is_a?(Array)
    end

    # "" is how deps.dev renders "no deprecation message"; nil keeps an absent
    # reason from rendering as a present blank.
    def presence(value)
      value unless value.nil? || value.to_s.empty?
    end

    # Coerce an advisory alias to a string id. A BARE non-string alias is deps.dev
    # ALPHA-API schema drift: coerce it (a non-string alias makes the advisory-merge
    # sort raise, which strips a gem of ALL its signals and reads a vulnerable gem
    # clean) but warn once so the drift surfaces rather than passing invisibly, the
    # same "loud on schema drift" stance as the advisory-count canary.
    def normalize_alias(raw)
      return raw["id"]&.to_s if raw.is_a?(Hash)
      return raw if raw.is_a?(String) || raw.nil?

      warn_alias_drift(raw)
      raw.to_s
    end

    # Warn once per run (not per alias), matching CvssHelper's warn-once stance.
    def warn_alias_drift(raw)
      return if @alias_drift_warned

      @alias_drift_warned = true
      warn("warning: deps.dev returned a non-string advisory alias (#{raw.class}); the ALPHA API schema may have drifted")
    end

    # The OpenSSF "Maintained" check score (0-10), or nil when it's absent. A
    # malformed (non-array) `checks` payload also yields nil rather than raising:
    # this is a best-effort enrichment and must never crash the per-gem audit and
    # vanish the gem from the output via the workflow's rescue.
    def maintained_check_score(scorecard)
      Array(scorecard["checks"]).find { |c| c.is_a?(Hash) && c["name"] == "Maintained" }&.dig("score")
    end

    # Builds a deps.dev project id ("host/owner/repo", or a deeper path for
    # GitLab subgroups) from the SOURCE_REPO link URL. GitHub/Bitbucket projects
    # are always host/owner/repo, but GitLab namespaces nest arbitrarily
    # (host/group/subgroup/.../project), so we can't just keep three segments.
    def extract_project_id(body)
      url = body.dig("links")&.find { |l| l["label"] == "SOURCE_REPO" }&.dig("url")
      return if url.nil?

      # deps.dev returns SOURCE_REPO in many shapes: `https://`, but also `git://`,
      # `git+https://`, `git+ssh://git@...`, `ssh://git@...`. Strip the `git+` prefix,
      # any `scheme://`, and ssh userinfo (`git@`) so what remains is host/owner/repo.
      # Left unnormalized, a git-scheme URL mis-parses (host becomes `git:`), which
      # 400s the projects lookup and drops the repo signals.
      # A fragment or query (`...bar.git#main`, `...?tab=readme`) isn't part of
      # the repository's path.
      cleaned = url.strip.sub(/[#?].*\z/m, "").delete_prefix("git+").sub(%r{\A[a-z][a-z0-9+.-]*://}i, "").sub(%r{\A[^/@]+@}, "")
      # scp-style git remotes separate host from path with a colon (`host:owner/repo`)
      # rather than a slash. Convert it so the split yields host/owner/repo, but leave
      # a real port (`host:443/...`) alone -- a colon before a digit isn't a path.
      cleaned = cleaned.sub(%r{\A([^/:]+):(?=\D)}, '\1/')
      host, *segments = cleaned.split("/")
      host = host&.downcase&.delete_prefix("www.")
      segments = repo_path_segments(host, segments)
      return if host.nil? || segments.empty?

      [host, *segments].join("/")
    end

    # Trims a repo URL's path to just the project. On GitLab the project path
    # ends at the "/-/" separator (before tree/blob/etc) and may be nested;
    # elsewhere it's owner/repo. Drops trailing slashes and a ".git" suffix.
    # github.com top-level paths that are not user/org repositories; deps.dev
    # occasionally returns one as SOURCE_REPO (a github.com/sponsors/<user> funding
    # link). Parsing it as owner/repo yields a 404 and a blank repo cell, so treat a
    # reserved first segment as "no repo" rather than a bogus lookup.
    GITHUB_RESERVED_PATHS = [
      "sponsors", "orgs", "marketplace", "apps", "topics", "settings", "notifications", "about", "pricing", "features", "security", "contact"
    ].freeze

    def repo_path_segments(host, segments)
      segments = segments.reject(&:empty?)

      if host.to_s.start_with?("gitlab.")
        separator = segments.index("-")
        segments = segments[0...separator] if separator
      else
        return [] if host.to_s.casecmp?("github.com") && GITHUB_RESERVED_PATHS.include?(segments.first&.downcase)

        segments = segments.first(2)
      end

      segments[-1] = segments[-1].delete_suffix(".git") unless segments.empty?
      segments
    end

    # The version with the newest publishedAt, used only when no version is
    # flagged default. Versions without a publishedAt are dropped; the rest
    # compare lexicographically (deps.dev returns RFC3339 UTC, so string order
    # is chronological), and a dated release always wins over an undated one.
    def newest_version(versions, system: :rubygems)
      versions
        .select { |v| v.is_a?(Hash) && v["publishedAt"] && !superseded?(v, system) }
        .max_by { |v| v["publishedAt"].to_s }
    end

    def encode(value)
      URI.encode_www_form_component(value.to_s)
    end
  end
end
