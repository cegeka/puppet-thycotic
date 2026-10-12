#!/usr/bin/ruby
#
# Copyright 2012 Nextdoor.com, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# The 'thycotic' module is a Ruby class that retrieves data
# from Thycotic's 'Secret Server' at a given URL with specified credentials.
#
# For security purposes, these credentials are loaded up from a local file
# that must be *manually* placed into /etc/puppet/thycotic
#
# Example Usage:
#   require 'thycotic.rb'
#   thycotic = Thycotic.new( {
#      :username => 'user',
#      :password => 'password',
#      :orgcode  => 'orgcode',
#      :domain   => 'domain',
#      :debug    => true,
#      } )
#   secret = thycotic.getSecret(secretid)
#

require 'base64'
require 'etc'
require 'filecache'
require 'puppet'
require 'rubygems'
require 'timeout'
require 'yaml'
require "uri"
require "net/http"
require 'parseconfig'
require "json"

# Some static variables that control the overall behavior of the module
SHORT_TERM_CACHE_TIMEOUT=21600  # 6 hours
SHORT_TERM_CACHE_NAME='thycotic'
LONG_TERM_CACHE_TIMEOUT=108000
LONG_TERM_CACHE_NAME='thycotic-long-term'
CACHE_PATH='/tmp'
CACHE_DEFAULT_OWNER='puppet'
CACHE_DEFAULT_GROUP='puppet'
CACHE_DEFAULT_MODE=0750
DOMAIN_DEFAULT=''
CONNECT_TIMEOUT=60 # [sec]
SEND_TIMEOUT=120 # [sec]
RECEIVE_TIMEOUT=60 # [sec]
SSL_VERIFY_MODE='OpenSSL::SSL::VERIFY_NONE' # secretserver has a bad cert
SANITIZE_CONTENT=true
SERVICEURL=''

# Hard-coded list of Secret Server field slugs that are intentionally omitted from persisted YAML cache entries.
# These slugs are treated as known-bad for cache persistence and require code review to change.
# This is intended to blacklist known binary content by slug as they will break secret caching and consumption.
# Any and all blacklisted slugs should have no actual usage through Puppet, as:
# - using a blacklisted slug, or rather the corresponding field name, in Puppet effectively breaks Puppet runs.
# - backlisted slugs apply to all secrets, they do not target specific secrets.
#
# Rationale behind blacklisted slugs (update when slugs are added or removed):
# - pfx: PFX certificates are provided by Wintel from public issuers, these are only used to extract PEM certificates and key.
#        PFX certificates are not Puppet managed, but they are in a binary format that fails to cache the whole secret.
BLACKLISTED_SECRET_SLUGS=['pfx']

# The 'thycotic' class is used to retrieve passwords/keys from the Thycotic SecretServer Online by using their API.
class Thycotic
  # This is the class object initializer for this Thycotic interface
  #
  # * *Args*:
  #   - *params* -> A hash with the following keys:
  #     - +username+ -> The login username
  #     - +password+ -> The login password
  #     - +orgcode+ -> The login organization code associated with the above login
  #     - +domain+ ->  The login 'domain' that the above credentials are associated with
  #     - +serviceurl+ -> The remote web services URL
  #                     (default: https://www.secretserveronline.com/webservices/SSWebService.asmx)
  #     - +debug+ -> Should debug logging be enabled (strongly recommend you disable this, very insecure!)
  #                (default: false)
  #     - +log_stdout+ -> log to stdout, handy to debug issues consuming PIM secrets but can potentially expose sensitive information, use for local debug only.
  #     - +cache_path+ -> Filesystem location to cache results (default: /tmp)
  #
  def initialize(params)
    # Fill in any missing parameters to the supplied parameters hash
    @params = params
    @params[:serviceurl]       ||= SERVICEURL
    @params[:cache_path]       ||= CACHE_PATH
    @params[:debug]            ||= false
    @params[:cache_owner]      ||= CACHE_DEFAULT_OWNER
    @params[:cache_group]      ||= CACHE_DEFAULT_GROUP
    @params[:cache_mode]       ||= CACHE_DEFAULT_MODE
    @params[:domain]           ||= DOMAIN_DEFAULT
    @params[:connect_timeout]  ||= CONNECT_TIMEOUT
    @params[:send_timeout]     ||= SEND_TIMEOUT
    @params[:receive_timeout]  ||= RECEIVE_TIMEOUT
    @params[:ssl_verify_mode]  ||= SSL_VERIFY_MODE
    @params[:sanitize_content] ||= SANITIZE_CONTENT
    @params[:blacklisted_secret_slugs] ||= BLACKLISTED_SECRET_SLUGS

    # Normalize hard-coded blacklisted slugs once at initialization time so the rest of the class can do simple case-insensitive exact matches.
    # These slugs identify file-backed fields that should still be fetched from the API but should not be persisted in the YAML cache.
    @params[:blacklisted_secret_slugs] = Array(@params[:blacklisted_secret_slugs]).map do |slug|
      slug.to_s.strip.downcase
    end.reject do |slug|
      slug.empty?
    end

    log("log_stdout enabled.")
    log("Configured blacklisted_secret_slugs: #{@params[:blacklisted_secret_slugs].join(', ')}")

    # Take just the serviceurl parameter and check if there is a 3xx redirect response code header.
    log("Validate serviceurl #{@params[:serviceurl]}")

    url = URI(@params[:serviceurl])
    https = Net::HTTP.new(url.host, url.port)
    https.use_ssl = true
    https.verify_mode = eval(@params[:ssl_verify_mode]) if @params[:ssl_verify_mode]
    https.open_timeout = @params[:connect_timeout] if @params[:connect_timeout]
    https.read_timeout = @params[:receive_timeout] if @params[:receive_timeout]

    request = Net::HTTP::Get.new(url)
    response = https.request(request)

    # HTTP response codes which are indicative of an actual redirect that should be followed. E.g.:
    # - 302: default HTTP response code for unauthenticated request, should not change the serviceurl.
    # - 307: valid redirect that should be followed, i.e.: when Secret Server is being migrated, moved, domain/url is being altered.
    # Other response codes have not been evaluated yet as we have not yet encountered them.
    rewrite_redirect_codes = [307]

    # If there is a HTTP response code, check if it is one defined above as one that warrants a serviceurl change.
    # We will set the redirect location (if any) to try and gracefully recover from potential failure in the secret fetching flow.
    if rewrite_redirect_codes.include?(response.code.to_i)
      if response['location']
        log("serviceurl param with value \"#{@params[:serviceurl]}\" has a #{response.code} redirect response code which is likely to break secret fetching. The serviceurl param value will be set to \"#{response['location']}\".")
        @params[:serviceurl] = response['location']
      else
        log("serviceurl param with value \"#{@params[:serviceurl]}\" has a #{response.code} redirect response code but no \"location\" header. Expect secret fetching to fail.")
      end
    else
      log("serviceurl param with value \"#{@params[:serviceurl]}\" has a #{response.code} response code which is not defined in the (hard-coded) rewrite_redirect_codes (#{rewrite_redirect_codes}) that are acted upon to change the serviceurl.")
    end

    # If debug logging is enabled, we log out our entire parameters dict, including the password/username that were supplied.
    # Debug mode is dangerous and meant to only be used during troubleshooting.
    @params.each do |k,v|
      if k != :password
        log("Initialization params: #{k} => #{v}")
      end
    end

    # Make sure that the required parameters WERE supplied
    if @params[:username].nil? \
            or @params[:password].nil? \
            or @params[:orgcode].nil?
       raise 'Missing parameters. See header above for instructions.'
    end

    # Make sure that a short-term and long-term file cache is available.
    if not @params[:cache_path].nil?
      @cache = _init_cache(
        'short-term', SHORT_TERM_CACHE_NAME, SHORT_TERM_CACHE_TIMEOUT)

      @long_term_cache = _init_cache(
        'long-term', LONG_TERM_CACHE_NAME, LONG_TERM_CACHE_TIMEOUT)
    end
  end

  def _init_cache(description, cache_name, cache_timeout)
    # * *Args*:
    #   - +description+   -> Human readable name. Only used for logs.
    #   - +cache_name+    -> Filename of the cache. Does not include path.
    #   - +cache_timeout+ -> Seconds to keep cache values valid.
    #
    # * *Raises*:
    #   - ArgumentError for getpwnam and getgrnam if user/group does not exist
    #   - Errno::EPERM for chown and chmod if operation is not permitted.
    #
    # * *Returns*:
    #   - Newly created descriptor of the FileCache()
    #
    cache_file = @params[:cache_path] + '/' + cache_name

    log("Initializing `%s` cache in %s with timeout %s" % [
      description, cache_file, cache_timeout])

    # Create the file, set ownership and mode.
    cache = FileCache.new(cache_name, @params[:cache_path], cache_timeout)
    #_update_cache_permissions(cache_file)
    return cache
  end

  # def _update_cache_permissions(cache_file)
  #   # * *Args*:
  #   #   - +cache_file+ -> File descriptor for which to change mode and owner
  #   #
  #   if File.readlines("/proc/1/cgroup").grep(/docker|lxc|crio/).any?
  #     return true
  #   else
  #     owner = Etc.getpwnam(@params[:cache_owner]).uid
  #     group = Etc.getgrnam(@params[:cache_group]).gid

  #     FileUtils.chmod(@params[:cache_mode], cache_file)
  #     FileUtils.chown_R(owner, group, cache_file)
  #   end
  # end

  def log(msg, identifier = nil)
    # Reports a log message if debugging is enabled
    # Optionally print log messages to stdout if enabled
    #
    # * *Args*:
    #   - +msg+ -> String contents of the message to report
    #   - +identifier+ -> String contents of a helpful identifier, e.g.: filename where log() is invoked
    #
    if @params[:debug]
      Puppet.warning(msg)
    else
      Puppet.debug(msg)
    end
    # Convenience stdout logging
    if @params[:log_stdout]
      # If no identifier is set, set default value (this file name)
      if identifier.nil?
        identifier = 'thycotic.rb'
      end
      # Output identifier and msg to stdout
      puts "[#{identifier}] #{msg}"
    end
  end

  def sanitize_content(content, secretid, field)
    # Strip any characters which are known to cause issues.
    #
    # * *Args*:
    #   - +content+ -> String content which are to be sanitized
    #
    # Historically this has been disabled on all environments, due to the fact that the sanitize_content configuration parameter was never evaluated properly.
    # So enabling it with the long-standing content to gsub has an enormous blast radius so it was not applied but retained here for reference.
    # The new gsub'd characters are known to:
    #   - fail to write to cache file on Puppet Server where it is processed through jRuby,
    #   - not fail in a Vagrant context as it would not pass through jRuby between API payload and cache file.
    #   - cause such an enormous resource usage on Puppet Server, due to locking up jRuby, that it took down the whole Puppet Server.
    #
    # Ideally we would be able to define any and all _special_ character here that could cause issues, realistically, we currently do not
    # know what is in place without causing issues so we cannot just remove characters and potentially impacting perfectly functional managed secret values.
    # Unfortunately, a simple string replace won't do. Content is returned is not returned with consistent encoding, meaning that removing specific
    # characters needs to happen based on content encoding. In some cases characters need to be provided as actual character, other encoding may require unicode codepoints.
    # It should also be noted that not all encoding should leverage the same approach to character removal.
    #
    # Historically set to remove not zero-width space characters. Disabled but retained as it presumably was never actively used after implementation.
    # return content.gsub(/[\u180e\u200b\u200f\ufeff]/, '')
    #
    # Reference of sanitized (removed) characters:
    # - `’` in ASCII-8BIT (binary, raw bytes, commonly w/ Vagrant) encoded content as well as UTF-8 (commonly on Puppet Server) content

    # Get content encoding.
    content_encoding = content.encoding.name
    log("Unsanitized string for secret #{secretid}/#{field} is encoded as #{content_encoding}")

    # Sanitize ASCII-8BIT encoded content.
    if content_encoding == "ASCII-8BIT"
      log("Sanitizing ASCII-8BIT content of secret #{secretid}/#{field}")
      # Define array of characters to remove in ASCII-8BIT encoded content.
      sanitize_chars_ascii_8bit = ["’"]
      # Loop through array of ASCII-8BIT characters to remove.
      for sanitize_char_ascii_8bit in sanitize_chars_ascii_8bit
        log("Removing '#{sanitize_chars_ascii_8bit}' from ASCII-8BIT content of secret #{secretid}/#{field}")
        # Force encode character to remove to ASCII-8BIT and remove it from content.
        sanitized_content = content.gsub!(sanitize_char_ascii_8bit.force_encoding("ASCII-8BIT"), "")
      end

    # Sanitize UTF-8 encoded content.
    elsif content_encoding == "UTF-8"
      log("Sanitizing UTF-8 content of secret #{secretid}/#{field}")
      # Define array of characters to remove in UTF-8 encoded content.
      sanitize_chars_utf_8 = ["’"]
      # Loop through array of ASCII-8BIT characters to remove.
      for sanitize_char_utf_8 in sanitize_chars_utf_8
        log("Removing '#{sanitize_char_utf_8}' from UTF-8 content of secret #{secretid}/#{field}")
        # Force encode character to UTF-8 and remove it from content.
        sanitized_content = content.delete(sanitize_char_utf_8.force_encoding("UTF-8"))
      end
    end
    log("Content for secret #{secretid}/#{field} has been sanitized")

    return sanitized_content
  end

  def getSecret(secretid)
    # * *Args*:
    #   - +secretid+ -> Secret ID to retrieve
    #
    # * *Returns*:
    #   - Hash containing key/value pairs from the secret retrieved looking like:
    #       hash = {
    #         "<secret field name>" = "<secret content>"
    #         "<secret field name>" = "<secret content>"
    #         "<secret field name>" = "<secret content>"
    #       }
    #
    # * *Raises*:
    #   - An exception in the event that the secret cannot be retrieved
    #
    log("getSecret() called with secret ID #{secretid}")
    $secret = (getSecretFromCache(@cache, secretid) ||
               getAndCacheSecretFromAPI(secretid) ||
               getSecretFromCache(@long_term_cache, secretid))

    if not $secret
      # Finally, if we got here then we raise an exception. We couldn't get the secret value from any of the sources.
      raise "Could not retrieve secret with ID #{secretid} from short or long term cache, or the API services. Please troubleshoot."
    end

    return $secret
  end

  private

  def inspect_yaml_cache_safety(content)
    # Inspect string content for traits that make it risky to cache through the current YAML-based file cache implementation.
    #
    # This is intentionally a logging/inspection helper only. It does not alter content, skip caching, or raise exceptions back to callers.
    # Its purpose is to catalog file-backed secret fields that appear binary-like or that fail a YAML dump/load round-trip,
    # so we can later make informed decisions about cache behavior without changing functionality in this phase.
    #
    # * *Args*:
    #   - +content+ -> String content to inspect for YAML cache safety
    #
    # * *Returns*:
    #   - Hash containing:
    #     - +:risky+ -> Boolean, whether any risk indicators were detected
    #     - +:encoding+ -> Best-effort encoding name for the content
    #     - +:reasons+ -> Array of short reason strings describing the findings
    result = {
      risky: false,
      encoding: nil,
      reasons: []
    }

    return result if content.nil? || !content.is_a?(String)

    result[:encoding] = content.encoding.name

    result[:reasons] << 'invalid_encoding' unless content.valid_encoding?
    result[:reasons] << 'ascii_8bit' if result[:encoding] == 'ASCII-8BIT'
    result[:reasons] << 'contains_nul' if content.bytes.include?(0)

    begin
      yaml_dump = YAML.dump(content)
    rescue Exception
      result[:reasons] << 'yaml_dump_failed'
      result[:risky] = true
      return result
    end

    begin
      yaml_loaded = YAML.load(yaml_dump)
    rescue Exception
      result[:reasons] << 'yaml_load_failed'
      result[:risky] = true
      return result
    end

    result[:reasons] << 'yaml_roundtrip_mismatch' unless yaml_loaded == content

    if yaml_loaded.is_a?(String) && yaml_loaded.encoding.name != result[:encoding]
      result[:reasons] << 'yaml_roundtrip_encoding_changed'
    end

    result[:risky] = !result[:reasons].empty?
    result
  rescue Exception
    {
      risky: true,
      encoding: (content.encoding.name rescue 'unknown'),
      reasons: ['cache_safety_inspection_failed']
    }
  end

  def blacklisted_secret_slug?(slug)
    # Determine whether a slug is part of the hard-coded cache blacklist. The comparison is normalized so callers can pass raw API values directly.
    #
    # * *Args*:
    #   - +slug+ -> Secret Server field slug
    #
    # * *Returns*:
    #   - Boolean, true when the slug is blacklisted from YAML cache persistence.
    return false if slug.nil?

    @params[:blacklisted_secret_slugs].include?(slug.to_s.strip.downcase)
  end

  def log_yaml_cache_safety_if_risky(content, secretid, field_name, slug, filename = nil)
    # Emit a metadata-only log message when file-backed secret content looks unsafe to persist in the YAML cache.
    #
    # Blacklisted slugs get a stronger message because they are deliberately left out of persisted cache entries. Any later Puppet request for such a field will not find it in cache and will error with the current implementation.
    # Non-blacklisted risky slugs still log as an early warning so new cache problems can be detected before they need to be blacklisted.
    #
    # The log message is deliberately limited to identifiers and detection reasons. It must never include secret contents.
    # This keeps the helper safe to use in production while still making it possible to identify which secrets/fields are likely to cause YAML cache issues.
    #
    # * *Args*:
    #   - +content+ -> String content to inspect
    #   - +secretid+ -> Secret ID for log correlation
    #   - +field_name+ -> Human-readable field name returned by the API
    #   - +slug+ -> Secret Server field slug
    #   - +filename+ -> Optional filename for file-backed secret fields
    #
    # * *Returns*:
    #   - Nil. Logs only when risk indicators are present.
    inspection = inspect_yaml_cache_safety(content)

    return unless inspection[:risky]

    filename_fragment = filename.nil? || filename == '' ? '' : ", filename=#{filename}"

    if blacklisted_secret_slug?(slug)
      log("[CACHE BLACKLIST WARNING]: Secret ID #{secretid}/#{field_name} (slug=#{slug}#{filename_fragment}) is blacklisted from YAML cache persistence. It will not be cached, and later Puppet requests for this field will not find it in cache and will error.")
    else
      log("[CACHE SAFETY WARNING]: Secret ID #{secretid}/#{field_name} (slug=#{slug}#{filename_fragment}) may be unsafe to cache to YAML: encoding=#{inspection[:encoding]}, reasons=#{inspection[:reasons].join(', ')}")
    end
  end

  def blacklisted_secret_slug_file_field?(secret_item)
    # Determine whether a secret item should be excluded from persisted cache entries based on its slug.
    # We scope this to file-backed fields only so the hard-coded blacklist does not unexpectedly affect ordinary text fields.
    #
    # The field is still retrieved from the API and may still be returned to the live caller; this helper only decides whether it belongs in the cached representation written to disk.
    # Because blacklisted fields are omitted from cache, later Puppet requests for them will not find them in cache and will error with the current implementation.
    #
    # * *Args*:
    #   - +secret_item+ -> Hash for a single secret item returned by the API
    #
    # * *Returns*:
    #   - Boolean, true when the item is a file-backed field whose slug is blacklisted from YAML cache persistence.
    return false unless secret_item['isFile'] == true
    blacklisted_secret_slug?(secret_item['slug'])
  end

  def log_blacklisted_secret_slug(secretid, secret_item)
    # Emit a metadata-only log message when a blacklisted file-backed field is intentionally left out of the persisted cache.
    # This makes the behavior observable in production without leaking any secret content.
    #
    # Blacklisted fields remain available during the live API-backed request, but once the filtered cache entry is written, later Puppet requests for the same field will not find it in cache and will error with the current implementation.
    #
    # * *Args*:
    #   - +secretid+ -> Secret ID for log correlation
    #   - +secret_item+ -> Hash for a single secret item returned by the API
    #
    # * *Returns*:
    #   - Nil. Logs only the field identifiers and reason for exclusion.
    filename_fragment = secret_item['filename'].nil? || secret_item['filename'] == '' ? '' : ", filename=#{secret_item['filename']}"
    log("Skipping blacklisted secret slug for Secret ID #{secretid}/#{secret_item['fieldName']} (slug=#{secret_item['slug']}#{filename_fragment}) from YAML cache. Later Puppet requests for this field will not find it in cache and will error.")
  end

  def getSecretFromCache(cache, secretid)
    # Returns a secret from a supplied cache object. Handles any exceptions and returns either the secret, or a Nil value.
    #
    # * *Args*:
    #   - +cache+ -> The filecache object to search
    #   - +secretid+ -> The secretid to look for
    #
    # * *Returns*:
    #   - false: If no secret was found
    #   - Hash containing the secret from the filecache object
    #

    # Quick check. If the supplied cache object is nil, or the secret id is nil, then just return nil.
    if cache.nil? or secretid.nil?
      # supplumental debug message if somehow both cache object and secret id are nil
      log("getSecretFromCache() with #{secretid}: cache object and secret id are both nil")
      return false
    end

    # Grab the name of the cache object for logging
    cache_name = cache.instance_variable_get("@root")

    # Attempt to get the Secret ID from the cache now
    log("Getting #{secretid} from #{cache_name}")
    begin
      # assign loaded value to var so we can return it after a debug message
      cached_secret = YAML::load(cache.get(secretid))
      # debug message, assuming variable assignment did not fail, we do not end up in rescue
      log("getSecretFromCache() with #{secretid}: found in cache")
      # return cached secret
      return cached_secret
    rescue Exception => e
      log("getSecretFromCache() with #{secretid}: not found in #{cache_name}.")
      return false
    end
  end

  def saveSecretToCache(cache, secretid, secretvalue)
    # Saves a supplied secret to the cache.
    # Handles any exceptions and returns quietly.
    # Will output debug logging during a failure, but thats it.
    #
    # * *Args*:
    #   - +cache+ -> The filecache object to write to
    #   - +secretid+ -> The secret ID number to use as the key
    #   - +Secretvalue+ -> The secret value to store
    #

    # Make sure that the three values were supplid. If any are Nil, log and exit safely.
    log("Saving #{secretid} on #{cache}")
    if secretid.nil?
      log("Secret ID cannot be Nil!")
      return
    end
    if cache.nil?
      log("Caching disabled, not storing Secret ID #{secretid}")
      return
    end
    if secretvalue.nil?
      log("Missing value for Secret ID #{secretid}. Not storing.")
      return
    end

    # Grab the name of the cache object for logging
    cache_name = cache.instance_variable_get("@root")

    # Now try to save the secret to the cache. If it fails, just return.
    begin
      log("Saving Secret ID '#{secretid}' to #{cache_name}")
      cache.set(secretid,secretvalue.to_yaml)
    rescue Exception =>e
      log("Failed saving Secret ID #{secretid} to #{cache_name}: #{e}.")
    end

    #_update_cache_permissions(cache_name)
  end

  def getAndCacheSecretFromAPI(secretid)
    # Contacts the API service and retrieves the secret hash.
    # Handles all exceptions and either returns a Nil value, or the hash data from the API.
    #
    # *Args*:
    #   - +secretid+ -> Secret ID to retrieve
    #
    # * *Returns*:
    #   - false: If no secret was found.
    #   - Hash containing key/value pairs from the secret retrieved looking like:
    #       hash = {
    #         "<secret field name>" = "<secret content>"
    #         "<secret field name>" = "<secret content>"
    #         "<secret field name>" = "<secret content>"
    #       }
    #

    # This whole thing is wrapped in a single Begin/Rescue loop because the failure handling is the same no matter what.
    # Return Nil and throw a log message.
    begin
      if @token.nil?
        # If @cache.get('token') fails for any reason, we're caught by
        # the 'rescue' statement below and a new token is generated.
        @token = @cache.get('rest_api_token')
      end

      tries=0
      max_tries=3

      # Do the API request for the secret that needs to be retrieved. Here we will also check if the token is still valid and if not rerequest it.
      # In case this fails we return false on the entire function with the correct response.
      # In case we receive anything else then 200 on the call after authentication, we a raise an error

      url = URI("#{@params[:serviceurl]}/api/v2/secrets/#{secretid}")
      https = Net::HTTP.new(url.host, url.port)
      https.use_ssl = true
      https.verify_mode = eval(@params[:ssl_verify_mode]) if @params[:ssl_verify_mode]
      https.open_timeout = @params[:connect_timeout] if @params[:connect_timeout]
      https.read_timeout = @params[:receive_timeout] if @params[:receive_timeout]

      begin
        # Ensure we have a valid token
        if @token.nil?
          log("No token available, getting new token...")
          @token = getToken()
        end

        request = Net::HTTP::Get.new(url)
        request["Authorization"] = "Bearer #{@token}"
        log("Making API request to: #{url} with token")

        response = https.request(request)

        log("API response code: #{response.code}")

        if response.code =~ /^4\d{2}$/
          log("Token expired (4xx HTTP response code), getting new token...")
          @token = getToken()
          request["Authorization"] = "Bearer #{@token}"
          response = https.request(request)
        end
      rescue Exception=>e
        log("Unable to authenticate to API: #{e}")
        if tries < max_tries
          tries = tries + 1
          log("#{tries}/#{max_tries}) Trying again...")
          sleep(2)
          retry
        end
        log("Failed to retrieve token for API calls.")
        return false
      end

      if response.code != '200'
        log("API response code #{response.code} != 200")
        log("API response body: #{response.body}")
        begin
          error_data = JSON.parse(response.body)
          raise "#{error_data['message'] || response.body}"
        rescue JSON::ParserError
          raise "HTTP #{response.code}: #{response.body}"
        end
      end

      # From Thycotic we are returned a rather large hash of all kinds of data, but we really only want to return a few pieces.
      # We dynamically create a new Hash object here that looks like:
      #
      # hash = {
      #   "<secret field name>" = "<secret content>"
      #   "<secret field name>" = "<secret content>"
      #   "<secret field name>" = "<secret content>"
      # }
      #
      # In the event that any of the secret items returned are references to files, we go off and get those files and put the contents of the file into the hash.

      # Define the new Hash
      secret_hash = Hash.new
      # Build a second Hash specifically for cache persistence.
      # This allows the current request to see the full API response while omitting hard-coded blacklisted file-backed fields, such as unused PFX attachments, from the YAML cache.
      # The trade-off is that once the filtered cache entry is written, later Puppet requests for a blacklisted field will not find it in cache and will error with the current implementation.
      cacheable_secret_hash = Hash.new
      log("getAndCacheSecretFromAPI() secret_hash:  #{secret_hash}")

      # Check if returned body is able to be parsed to JSON
      begin
        result = JSON.parse(response.body)
      rescue JSON::ParserError => e
        log("Error parsing request from API to JSON format")
        return false
      end

      # Grab the returned data.
      # If its an array, fine.
      # If its not an array, wrap it in one just so the .each statement below works.
      secrets = result['items']

      unless secrets.kind_of?(Array)
        secrets = [secrets]
      end

      # Now for each element returned in the SecretItems XML section add it to the above hash.
      secrets.each do |s|
        # Make sure the secret supplied has a field name... if not, then its likely bogus data.
        if not s['fieldName'].nil?

          # In the event that we're looking at a File resource, we need to download the file.
          if s['isFile'] == true
            log("#{secretid}/#{s['fieldName']} is marked as file in the API response")
            if s['filename'] == ""
              content = ""
            else
              content = getFile(secretid, s['slug'])
              # log("secret file content: #{content}") # disabled to not leak secret content
            end
          else
            content = s['itemValue']
            # log("secret item value: #{content}") # disabled to not leak secret content
          end

          if s['isFile'] == true
            log_yaml_cache_safety_if_risky(content, secretid, s['fieldName'], s['slug'], s['filename'])
          end

          if @params[:sanitize_content]
            # log("Unsanitized secret content: #{content}") # disabled to not leak secret content
            content = sanitize_content(content, secretid, s['slug'])
            # log("Sanitized secret content:   #{content}") # disabled to not leak secret content
          end

          # If the content is 'nil', then the secret cannot possibly have held a value, so it must be bogus return data.
          # Even an empty secret will return a blank string.
          if not content.nil?
            log("Got secret content for Secret ID #{secretid}/#{s['fieldName']}")
            secret_hash[s['fieldName']] = content

            # Persist a filtered version of the secret to cache so known-problem file-backed slugs do not make the entire secret effectively uncacheable.
            # This is intentionally narrower than filtering the in-memory result because the live request may still need the full API response.
            if blacklisted_secret_slug_file_field?(s)
              log_blacklisted_secret_slug(secretid, s)
            else
              cacheable_secret_hash[s['fieldName']] = content
            end
          end
        end
      end
    rescue Exception =>e
      log("Error retrieving Secret ID #{secretid} from API service: #{e}")
      return false
    end

    # Attempt to save the secrets to our local cache.
    # These methods do not ever raise an exception.
    # If they occasionally fail, they swallow the exception and move on.
    log("saving secret id #{secretid} to cache")
    saveSecretToCache(@cache,secretid,cacheable_secret_hash)
    saveSecretToCache(@long_term_cache,secretid,cacheable_secret_hash)

    # If we got here, we got the secret. Return it.
    # log("secret_hash: #{secret_hash}") # disabled to not leak secret content
    return secret_hash
  end

  def getFile(secretid, slug)
    # This method retrieves file contents from the Secret Server with the supplied Secret ID and FileID.
    # This is meant to be used as an internal method by the getSecret() method.
    #
    # * *Args*:
    #   - +secretid+ -> The secret ID that the file belongs to
    #   - +fileid+ -> The file ID to download
    #
    # * *Returns*:
    #   - String containing the ocntents of the downloaded file
    #
    # * *Raises*:
    #   - An exception if the File cannot be downloaded for some reason
    #     after 3 retries.
    #
    tries = 0
    max_tries = 3
    begin
      url = URI("#{@params[:serviceurl]}/api/v1/secrets/#{secretid}/fields/#{slug}")

      https = Net::HTTP.new(url.host, url.port)
      https.use_ssl = true
      https.verify_mode = eval(@params[:ssl_verify_mode]) if @params[:ssl_verify_mode]
      https.open_timeout = @params[:connect_timeout] if @params[:connect_timeout]
      https.read_timeout = @params[:receive_timeout] if @params[:receive_timeout]

      request = Net::HTTP::Get.new(url)
      request["Authorization"] = "Bearer #{@token}"

      response = https.request(request)

      # First find out if we errored out for any reason.
      # If so, fail to return a result and instead raise an exception.
      if response.code == '404'
        # There is no actual data to return, but this is not a bad thing. There simply is no
        # key... so return false.
        log("SecretItemId #{slug} empty, returning empty string.")
        return ''
      end

      if response.code != '200'
        log("getFile() error retrieving #{secretid}/#{slug}: #{error}")
        raise "getFile() error retrieving #{secretid}/#{slug}: #{error}"
      end

      log("getFile() #{secretid}/#{slug} file retrieved...")
      return response.body
    rescue Exception=>e
      log("getFile #{secretid}/#{slug} retrieval failed: #{e}")
      if tries < max_tries
        tries = tries + 1
        log("getFile() #{secretid}/#{slug} (#{tries}/#{max_tries}) Trying again...")
        sleep(2)
        retry
      end

      # If we tried too many times, raise an exception.
      log("getFile() #{secretid}/#{slug} retrieval failed too many times: #{e}")
      raise "getFile() #{secretid}/#{slug} retrieval failed too many times: #{e}"
    end
  end

  # The following function will request a token from the oath endpoint of the pim API.
  # This token will be used in the rest of the retrieval procedure of a secret.
  # Initially it gets credentials and the API url from our thycotic.conf file.
  # This is then used to request the bearer token.
  # If the return code of the request is 200, it returns the token, otherwise it raises an error that it was not able to retrieve a token
  # We also set the @token value here as this is an instance var and will be used later on for easier use. We also add the token to the short term cache.
  # This is so we don't always request a new token everytime we query pim
  def getToken()

    username = CGI.escape(@params[:username])
    password = CGI.escape(@params[:password])
    api_url  = @params[:serviceurl]

    url = URI("#{api_url}/oauth2/token")

    https = Net::HTTP.new(url.host, url.port)
    https.use_ssl = true
    https.verify_mode = eval(@params[:ssl_verify_mode]) if @params[:ssl_verify_mode]
    https.open_timeout = @params[:connect_timeout] if @params[:connect_timeout]
    https.read_timeout = @params[:receive_timeout] if @params[:receive_timeout]

    request = Net::HTTP::Post.new(url)
    request["Content-Type"] = "application/x-www-form-urlencoded"
    request.body = "username=#{username}&password=#{password}&grant_type=password"

    log("Making token request to: #{url}")
    log("Request body: #{request.body}")
    response = https.request(request)

    log("Token response code: #{response.code}")
    log("Token response body: #{response.body}")

    if response.code != '200'
      raise "Unable to retrieve authentication token: HTTP #{response.code} - #{response.body}"
    end

    result = JSON.parse(response.body)

    # Save the token to our local object to prevent getting it again
    @token = result["access_token"]

    # Before returning the token, cache it (if there is a local cache)
    if not @cache.nil?
      log("Saving token to cache...")
      @cache.set('rest_api_token', @token)
    end

    return result["access_token"]
  end
end
