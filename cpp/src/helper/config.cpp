#include "watchdog/helper/config.hpp"

#include "config_toml.hpp"
#include "watchdog/gateway/listener.hpp"
#include "watchdog/helper/support.hpp"

#include <algorithm>
#include <fstream>
#include <iterator>

namespace watchdog::helper {
namespace {

std::optional<std::string> read_text(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return std::nullopt;
    std::string text{std::istreambuf_iterator<char>(file), {}};
    if (file.bad() || !core::valid_utf8(text)) return std::nullopt;
    return text;
}

}  // namespace

std::optional<CatalogConfigFacts> read_catalog_config_facts(std::string_view text) {
    const auto document = credentials::parse_toml(text);
    if (!document) return std::nullopt;
    CatalogConfigFacts facts;
    facts.active_provider = (*document)["model_provider"].value<std::string>();
    facts.configured_model = (*document)["model"].value<std::string>();
    if (facts.active_provider) {
        const auto url = (*document)["model_providers"][*facts.active_provider]["model_catalog_url"].value<std::string>();
        facts.provider_catalog_url_set = url.has_value();
        if (url) facts.provider_catalog_url_is_gateway = is_gateway_catalog_endpoint(*url);
    }
    facts.api_key_model_discovery = (*document)["features"]["api_key_model_discovery"].value_exact<bool>();
    return facts;
}

bool is_gateway_catalog_endpoint(std::string_view value) {
    const auto words = split_whitespace(value);
    if (words.size() != 1) return false;
    value = words.front();
    while (value.ends_with('/')) value.remove_suffix(1);
    return value == GATEWAY_CATALOG_ENDPOINT;
}

std::optional<std::vector<std::string>> catalog_model_ids(const core::Json& result) {
    const auto* models = result.get("data");
    if (!models || !models->as_array()) models = result.get("models");
    if (!models || !models->as_array()) return std::nullopt;
    if (const auto* cursor = result.get("nextCursor"); cursor && !cursor->is_null()) return std::nullopt;
    std::vector<std::string> ids;
    for (const auto& entry : *models->as_array()) {
        if (ids.size() >= 500) break;
        for (const auto key : {"id", "model"}) {
            const auto* field = entry.get(key);
            const auto* id = field ? field->as_string() : nullptr;
            if (id && !id->empty() && std::ranges::find(ids, *id) == ids.end()) {
                ids.push_back(*id);
                break;
            }
        }
    }
    return ids;
}

core::CatalogReport classify_provider_catalog(const CatalogConfigFacts* config,
                                              const std::vector<std::string>* model_ids) {
    core::CatalogReport report;
    if (model_ids) report.model_count = model_ids->size();
    if (!config) {
        report.detail = "config.toml unreadable";
        return report;
    }
    report.active_provider = config->active_provider;
    report.configured_model = config->configured_model;
    report.provider_catalog_url_set = config->provider_catalog_url_set;
    report.provider_catalog_url_is_gateway = config->provider_catalog_url_is_gateway;
    report.api_key_model_discovery = config->api_key_model_discovery;
    if (config->active_provider && *config->active_provider != "uos") {
        report.status = core::CatalogStatus::not_applicable;
        report.detail = "active provider is not the Ubiquity gateway";
    } else if (!config->configured_model) {
        report.detail = "no root model key in config.toml";
    } else if (!model_ids) {
        report.detail = "app-server model/list returned no result";
    } else {
        report.configured_model_present = std::ranges::find(*model_ids, *config->configured_model) != model_ids->end();
        if (*report.configured_model_present) {
            report.status = core::CatalogStatus::ok;
        } else {
            report.status = core::CatalogStatus::catalog_missing_model;
            report.detail = *config->configured_model + " is absent from the " + std::to_string(model_ids->size()) +
                " models this app-server advertises; the gateway catalog is not in use";
        }
    }
    return report;
}

std::optional<std::string> read_config_text(const std::filesystem::path& home) {
    return read_text(home / ".codex/config.toml");
}

std::optional<CatalogConfigFacts> read_catalog_config_facts_for(const HelperScope& scope) {
    const auto text = read_text(profile_home_for(scope, primary_profile()) / "config.toml");
    return text ? read_catalog_config_facts(*text) : std::nullopt;
}

std::optional<bool> gateway_provider_applicable(const std::filesystem::path& home) {
    const auto text = read_config_text(home);
    return text ? gateway::active_provider_is_local_gateway(*text) : std::nullopt;
}

std::optional<bool> gateway_provider_applicable(const HelperScope& scope) {
    const auto text = read_text(profile_home_for(scope, primary_profile()) / "config.toml");
    return text ? gateway::active_provider_is_local_gateway(*text) : std::nullopt;
}

}  // namespace watchdog::helper
