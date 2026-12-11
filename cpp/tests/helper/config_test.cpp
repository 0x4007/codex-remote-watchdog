#include "access_fixture.hpp"
#include "watchdog/helper/config.hpp"

#include <doctest.h>

namespace watchdog::helper::test {
namespace {

core::HelperEnvelope ensure_config(const std::filesystem::path& home) {
    AccessRuntime runtime;
    const auto result = run(home, *core::HelperInvocation::make(core::Verb::config_ensure), runtime);
    CHECK(runtime.fixed_calls == 0);
    CHECK(runtime.usage_calls == 0);
    return result;
}

std::size_t backups_in(const std::filesystem::path& directory) {
    std::size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(directory)) {
        if (entry.path().filename().string().starts_with("config.toml.bak-config-ensure-")) ++count;
    }
    return count;
}

TEST_CASE("config_ensure_adds_only_absent_keys_and_preserves_an_explicit_false") {
    const TempHome home("wd-catalog-");
    const auto path = home.path() / ".codex/config.toml";
    const std::string original = "model_provider = \"uos\"\n\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n";
    write_fixture(path, original);
    REQUIRE(::chmod(path.c_str(), 0640) == 0);
    const auto first = ensure_config(home.path());
    REQUIRE(first.ok == true);
    CHECK(field(first.fields, "changed") == core::Json(core::JsonArray{"model_catalog_url", "features.api_key_model_discovery"}));
    CHECK(first.detail == "restart the daemon to load the corrected keys");
    const auto text = read_fixture(path);
    CHECK(text == original + "model_catalog_url = \"http://127.0.0.1:7999/v1/models\"\n\n[features]\napi_key_model_discovery = true\n");
    CHECK(backups_in(path.parent_path()) == 1);
    const auto backup = path.parent_path() / ("config.toml.bak-config-ensure-" + std::to_string(ACCESS_NOW));
    CHECK(field(first.fields, "backup") == core::Json(backup.string()));
    CHECK(read_fixture(backup) == original);
    struct stat info{};
    REQUIRE(::stat(path.c_str(), &info) == 0);
    CHECK((info.st_mode & 0777U) == 0640U);

    const std::string explicit_false = "model_provider = \"uos\"\n\n[model_providers.uos]\nmodel_catalog_url = \"http://127.0.0.1:7999/v1/models\"\n\n[features]\napi_key_model_discovery = false\n";
    for (const auto& contents : {text, explicit_false}) {
        if (contents == explicit_false) write_fixture(path, contents);
        const auto mtime = std::filesystem::last_write_time(path);
        const auto again = ensure_config(home.path());
        REQUIRE(again.ok == true);
        CHECK(field(again.fields, "changed") == core::Json(core::JsonArray{}));
        CHECK(core::find(again.fields, "backup") == nullptr);
        CHECK(backups_in(path.parent_path()) == 1);
        CHECK(read_fixture(path) == contents);
        CHECK(std::filesystem::last_write_time(path) == mtime);
    }
}

TEST_CASE("config repair retains comments, quoted provider names, inline tables and unrelated keys") {
    const std::string url = "model_catalog_url = \"http://127.0.0.1:7999/v1/models\"";
    const std::string root = "model_provider = 'team.ü'\n";
    const std::vector<std::pair<std::string, std::string>> examples{
        {"features.api_key_model_discovery = false # operator\n[model_providers.'team.ü']\n# keep me\n",
         "features.api_key_model_discovery = false # operator\n[model_providers.'team.ü']\n" + url + "\n# keep me\n"},
        {"model_providers.'team.ü'.name = 'ç'\nfeatures = {}\n",
         "model_providers.'team.ü'.name = 'ç'\nmodel_providers.'team.ü'." + url + "\nfeatures = { api_key_model_discovery = true }\n"},
        {"model_providers . 'team.ü'  . name='keep'\nfeatures . extra=false\n",
         "model_providers . 'team.ü'  . name='keep'\nmodel_providers . 'team.ü'  ." + url +
         "\nfeatures . extra=false\nfeatures .api_key_model_discovery = true\n"},
        {"model_providers = { 'team.ü' = { x=1 } }\nfeatures = { # preserve\n x=1,\n}\n",
         "model_providers = { 'team.ü' = { x=1 , " + url + " } }\nfeatures = { # preserve\n x=1, api_key_model_discovery = true ,\n}\n"},
        {"[model_providers.'team.ü'.nested]\nx=1\n[features.more]\nx=2\n",
         "\n[model_providers.'team.ü']\n" + url + "\n[model_providers.'team.ü'.nested]\nx=1\n\n[features]\napi_key_model_discovery = true\n[features.more]\nx=2\n"},
    };
    const TempHome home("wd-config-layout-");
    const auto path = home.path() / ".codex/config.toml";
    for (const auto& [original, updated] : examples) {
        write_fixture(path, root + original);
        REQUIRE(ensure_config(home.path()).ok == true);
        CHECK(read_fixture(path) == root + updated);
        REQUIRE(ensure_config(home.path()).ok == true);
    }
}

TEST_CASE("malformed or ambiguous config is reported without a write or backup") {
    const TempHome home("wd-config-invalid-");
    const auto path = home.path() / ".codex/config.toml";
    const auto missing = ensure_config(home.path());
    CHECK(missing.ok == false);
    CHECK(missing.detail == "config.toml is not a readable regular file");
    for (const auto& [original, detail] : std::vector<std::pair<std::string, std::string>>{
            {"invalid = [\n", "config.toml is not valid TOML"},
            {"x+y=1\n", "config.toml is not valid TOML"},
            {"è=1\n", "config.toml is not valid TOML"},
            {"x=0x1p4\n", "config.toml is not valid TOML"},
            {"model='uos'\n", "model_provider is not set"},
            {"model_provider='other'\n", "[model_providers.other] not found"},
            {"features = false\nmodel_provider='uos'\n[model_providers.uos]\n", "[features] is not a table"}}) {
        write_fixture(path, original);
        const auto mtime = std::filesystem::last_write_time(path);
        const auto reply = ensure_config(home.path());
        CHECK(reply.ok == false);
        CHECK(reply.detail == detail);
        CHECK(read_fixture(path) == original);
        CHECK(std::filesystem::last_write_time(path) == mtime);
        CHECK(backups_in(path.parent_path()) == 0);
    }
    const auto real = home.path() / "elsewhere";
    std::filesystem::rename(path, real);
    std::filesystem::create_symlink(real, path);
    CHECK(ensure_config(home.path()).detail == "config.toml is not a readable regular file");
    CHECK(backups_in(path.parent_path()) == 0);
}

TEST_CASE("config edits use original byte positions after a multiline Unicode value") {
    const TempHome home("wd-config-unicode-");
    const auto path = home.path() / ".codex/config.toml";
    const std::string provider = "model_provider = \"\"\"org.\\\n  ü🦀\"\"\"\n";
    const std::string inline_provider = "model_providers = { \"org.ü🦀\" = { label = \"\"\"a\\\n  é\"\"\"";
    const std::string suffix = " } } # note 🦀\n";
    write_fixture(path, provider + inline_provider + suffix);
    const auto result = ensure_config(home.path());
    REQUIRE(result.ok == true);
    CHECK(field(result.fields, "provider") == core::Json("org.ü🦀"));
    CHECK(read_fixture(path) == provider + inline_provider +
        " , model_catalog_url = \"http://127.0.0.1:7999/v1/models\" } } # note 🦀\n\n[features]\napi_key_model_discovery = true\n");
}

TEST_CASE("config repair preserves child table comments and multiline string bytes") {
    const TempHome home("wd-config-encoding-");
    const auto path = home.path() / ".codex/config.toml";
    const std::string original = "\xef\xbb\xbfmodel_provider = 'uos'\r\nnote = '''left\r\n# text'''\r\n"
        "\r\n# keep child comment\r\n  [model_providers.uos.extra]\r\nx=1\r\n"
        "\r\n# keep flags\r\n[features.extra]\r\nx=2";
    write_fixture(path, original);
    const auto edited = ensure_config(home.path());
    REQUIRE(edited.ok == true);
    CHECK(read_fixture(path) == "model_provider = 'uos'\nnote = '''left\r\n# text'''\n"
        "\n[model_providers.uos]\nmodel_catalog_url = \"http://127.0.0.1:7999/v1/models\"\n"
        "\n# keep child comment\n  [model_providers.uos.extra]\nx=1\n"
        "\n[features]\napi_key_model_discovery = true\n\n# keep flags\n[features.extra]\nx=2\n");
    REQUIRE(field(edited.fields, "backup").as_string());
    CHECK(read_fixture(*field(edited.fields, "backup").as_string()) == original);

    const std::string complete = "\xef\xbb\xbfmodel_provider='uos'\r\n[model_providers.uos]\r\n"
        "model_catalog_url='keep'\r\n[features]\r\napi_key_model_discovery=false";
    write_fixture(path, complete);
    const auto mtime = std::filesystem::last_write_time(path);
    const auto unchanged = ensure_config(home.path());
    REQUIRE(unchanged.ok == true);
    CHECK(field(unchanged.fields, "changed") == core::Json(core::JsonArray{}));
    CHECK(core::find(unchanged.fields, "backup") == nullptr);
    CHECK(read_fixture(path) == complete);
    CHECK(std::filesystem::last_write_time(path) == mtime);
}

TEST_CASE("catalog facts retain pagination, presence, duplicate IDs and the 500-model limit") {
    const auto config = read_catalog_config_facts(
        "model_provider='uos'\nmodel='b'\n[model_providers.uos]\nmodel_catalog_url=' http://127.0.0.1:7999/v1/models/ '\n[features]\napi_key_model_discovery=false\n");
    REQUIRE(config);
    CHECK(config->provider_catalog_url_is_gateway == true);
    CHECK(config->api_key_model_discovery == false);
    auto ids = catalog_model_ids(parse(R"({"nextCursor":null,"models":[null,{"id":"a"},{"id":"a","model":"b"}]})"));
    REQUIRE(ids);
    CHECK(*ids == std::vector<std::string>{"a","b"});
    CHECK(classify_provider_catalog(&*config, &*ids).status == core::CatalogStatus::ok);
    CHECK_FALSE(catalog_model_ids(parse(R"({"nextCursor":"","data":[]})")));
    CHECK(classify_provider_catalog(&*config, nullptr).detail == "app-server model/list returned no result");

    core::JsonArray entries;
    for (int i = 0; i < 510; ++i) entries.emplace_back(core::JsonObject{{"id", std::to_string(i)}});
    ids = catalog_model_ids(core::JsonObject{{"data", std::move(entries)}});
    REQUIRE(ids);
    CHECK(ids->size() == 500);
    const auto absent = classify_provider_catalog(&*config, &*ids);
    CHECK(absent.configured_model_present == false);
    CHECK(absent.status == core::CatalogStatus::catalog_missing_model);
    CHECK(absent.detail == "b is absent from the 500 models this app-server advertises; the gateway catalog is not in use");
}

}  // namespace
}  // namespace watchdog::helper::test
