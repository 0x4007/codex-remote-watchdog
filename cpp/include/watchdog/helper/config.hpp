#pragma once

#include "watchdog/helper/helper.hpp"

namespace watchdog::helper {

inline constexpr std::string_view GATEWAY_CATALOG_ENDPOINT = "http://127.0.0.1:7999/v1/models";

struct CatalogConfigFacts {
    std::optional<std::string> active_provider;
    std::optional<std::string> configured_model;
    bool provider_catalog_url_set = false;
    std::optional<bool> provider_catalog_url_is_gateway;
    std::optional<bool> api_key_model_discovery;
};

[[nodiscard]] std::optional<CatalogConfigFacts> read_catalog_config_facts(std::string_view text);
[[nodiscard]] bool is_gateway_catalog_endpoint(std::string_view value);
[[nodiscard]] std::optional<std::vector<std::string>> catalog_model_ids(const core::Json& result);
[[nodiscard]] core::CatalogReport classify_provider_catalog(
    const CatalogConfigFacts* config, const std::vector<std::string>* model_ids);
[[nodiscard]] std::optional<std::string> read_config_text(const std::filesystem::path& home);
[[nodiscard]] std::optional<CatalogConfigFacts> read_catalog_config_facts_for(const HelperScope& scope);
[[nodiscard]] std::optional<bool> gateway_provider_applicable(const std::filesystem::path& home);
[[nodiscard]] std::optional<bool> gateway_provider_applicable(const HelperScope& scope);
[[nodiscard]] core::HelperEnvelope config_ensure(const HelperScope& scope, const core::Clock& clock);

}  // namespace watchdog::helper
