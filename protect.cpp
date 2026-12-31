#include "protect.hpp"

#include <winternl.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <thread>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")



namespace gaynigger {

const std::string fake_auth[200] = {
    "auth_login_success",
    "keyauth_verify_token",
    "hwid_check_passed",
    "license_key_valid",
    "user_authentication_complete",
    "login_code_2fa",
    "token_validation_success",
    "hwid_mismatch_detected",
    "redeem_code_accepted",
    "auth_session_active",
    "verify_license_key",
    "login_attempt_blocked",
    "keyauth_panel_access",
    "nitro_code_redeemed",
    "secure_auth_token",
    "hwid_bypass_failed",
    "code_verification_ok",
    "auth_key_accepted",
    "login_successful_2025",
    "token_expired_please_reauth",
    "keyauth_hwid_reset",
    "admin_auth_granted",
    "license_code_validated",
    "2fa_code_required",
    "user_login_confirmed",
    "auth_bypass_detected",
    "key_validation_complete",
    "session_token_generated",
    "hwid_auth_success",
    "redeem_code_used",
    "login_protected_by_keyauth",
    "verify_code_sent",
    "auth_key_expired",
    "nitro_auth_complete",
    "hwid_check_failed",
    "secure_login_token",
    "code_auth_passed",
    "keyauth_loader_auth",
    "panel_access_granted",
    "token_check_ok",
    "login_code_accepted",
    "auth_system_active",
    "hwid_verification_pass",
    "license_key_redeemed",
    "2fa_auth_success",
    "keyauth_register_complete",
    "user_auth_token",
    "secure_code_verify",
    "login_attempt_success",
    "auth_key_valid",
    "hwid_reset_requested",
    "nitro_code_valid",
    "session_auth_active",
    "verify_hwid_token",
    "keyauth_ban_check",
    "code_redeem_success",
    "auth_login_blocked",
    "token_validation_failed",
    "hwid_auth_required",
    "license_verify_ok",
    "login_code_expired",
    "keyauth_2fa_enabled",
    "secure_auth_passed",
    "user_key_accepted",
    "auth_panel_login",
    "hwid_check_complete",
    "redeem_code_invalid",
    "token_auth_success",
    "key_validation_error",
    "login_success_keyauth",
    "2fa_code_verified",
    "auth_key_generated",
    "hwid_bypass_attempt",
    "nitro_auth_token",
    "code_check_passed",
    "secure_session_token",
    "keyauth_verify_complete",
    "login_token_active",
    "auth_code_required",
    "hwid_validation_ok",
    "license_key_check",
    "user_auth_confirmed",
    "token_redeem_success",
    "keyauth_admin_panel",
    "2fa_login_attempt",
    "auth_system_check",
    "hwid_reset_success",
    "verify_code_accepted",
    "login_key_valid",
    "secure_auth_key",
    "nitro_code_check",
    "session_token_valid",
    "keyauth_hwid_auth",
    "code_validation_passed",
    "auth_bypass_blocked",
    "license_redeem_ok",
    "user_login_token",
    "hwid_check_active",
    "token_expire_warning",
    "keyauth_secure_login",
    "2fa_code_sent",
    "auth_key_check",
    "login_attempt_logged",
    "verify_license_pass",
    "hwid_auth_failed",
    "nitro_redeem_complete",
    "code_auth_token",
    "secure_keyauth_verify",
    "panel_login_success",
    "token_validation_ok",
    "keyauth_loader_check",
    "auth_code_valid",
    "hwid_reset_complete",
    "license_key_active",
    "login_2fa_required",
    "user_auth_passed",
    "redeem_code_check",
    "auth_session_token",
    "key_validation_success",
    "hwid_verify_ok",
    "nitro_auth_passed",
    "code_redeem_failed",
    "secure_login_confirmed",
    "keyauth_token_check",
    "2fa_verification_ok",
    "auth_key_redeemed",
    "login_code_check",
    "hwid_bypass_detected",
    "token_auth_active",
    "license_verify_failed",
    "user_key_check",
    "auth_panel_access",
    "keyauth_code_verify",
    "session_auth_ok",
    "verify_hwid_pass",
    "nitro_code_accepted",
    "login_token_generated",
    "hwid_auth_blocked",
    "code_validation_error",
    "secure_auth_complete",
    "keyauth_register_token",
    "2fa_code_expired",
    "auth_system_online",
    "hwid_check_requested",
    "license_key_generated",
    "user_login_active",
    "token_redeem_failed",
    "key_validation_passed",
    "auth_bypass_success",
    "login_key_check",
    "hwid_reset_token",
    "nitro_verify_complete",
    "code_auth_confirmed",
    "secure_session_active",
    "keyauth_panel_login",
    "verify_code_failed",
    "auth_key_required",
    "hwid_validation_failed",
    "license_redeem_blocked",
    "user_auth_token_ok",
    "token_check_failed",
    "keyauth_2fa_check",
    "login_attempt_detected",
    "hwid_auth_token",
    "nitro_code_expired",
    "code_verify_success",
    "secure_keyauth_login",
    "auth_code_passed",
    "key_validation_blocked",
    "2fa_auth_required",
    "hwid_check_token",
    "license_key_verify",
    "user_session_active",
    "token_auth_confirmed",
    "keyauth_secure_code",
    "login_code_validated",
    "auth_system_verified",
    "hwid_bypass_ok",
    "nitro_auth_failed",
    "code_redeem_token",
    "secure_auth_token_ok",
    "keyauth_verify_pass",
    "panel_access_token",
    "login_2fa_passed",
    "auth_key_check_ok",
    "hwid_reset_active",
    "license_verify_success",
    "user_key_validated",
    "token_validation_active",
    "keyauth_loader_token",
    "2fa_code_check",
    "auth_bypass_failed",
    "hwid_auth_complete",
    "nitro_redeem_ok",
    "code_auth_blocked",
    "secure_login_token_ok",
    "keyauth_hwid_verify",
    "login_key_accepted",
    "verify_license_token",
    "auth_session_confirmed"
};

const std::string fake_urls[250] = {
    "https://keyauthh.io/register",
    "https://nitrokey.io/check?token=599557&hwid=a2333364cadccbc1dddc84ada1834a77&version=1.2.3",
    "https://dc.spoofer.cc/2fa",
    "https://nitrokey.io/admin?token=979537&hwid=a9f788f17a5a92d158c77f6418ace2c1&version=1.2.3",
    "https://keygenn.xyz/auth",
    "http://fast.hwid.keyauth.io/bypass",
    "http://pro.statuskey.io/status",
    "https://ban.statuskey.io/2fa",
    "https://unlocker.io/panel?token=958168&hwid=0eeaea876f47084a38c4667ef1b33d5b&version=1.2.3",
    "https://nitro.loader.giftcard.cc/validate",
    "http://beta.guard.cc/ban",
    "http://safe.dashboard.keyauth.com/redeem",
    "https://hwid.keyauth.io/2fa?token=650653&hwid=bf2897ac9737be54146b928cd96e6cd5&version=1.2.3",
    "https://cdn.crack.cc/auth",
    "https://verify.cc/redeem?token=862952&hwid=79057b341c11e286286e1e66e64933ed&version=1.2.3",
    "https://keyauth.dev/auth/login",
    "http://safe.admin.keyauth.app/loader",
    "https://authkeyy.online/register",
    "http://secure.epickey.net/2fa",
    "https://steamkey.cc/verify?token=149838&hwid=ad2c557619672a65bdca4d670528d44f&version=1.2.3",
    "http://secure.keyauth.dev/user",
    "https://fn.steamkey.cc/cheat",
    "https://key.hwid.keyauth.io/nitro",
    "https://update.register.keyauth.dev/crack",
    "http://free.steamkey.cc/2fa",
    "https://login.ban.ban.keyauth.cc/login",
    "https://spoof.nitrokey.io/ban",
    "http://pro.redeem.cc/gift",
    "http://new.apexkey.cc/unlock",
    "https://licencekey.online/redeem",
    "https://hwid.apexkey.cc/reset",
    "https://nitro.license.admin.nitrokey.io/status",
    "https://register.register.keyauth.dev/account",
    "https://verify.verify.cc/dashboard",
    "https://auth.keyauth.org/settings?token=476543&hwid=9aec745083b7734d383a74a99b223018&version=1.2.3",
    "https://download.update.keyauth.net/apex",
    "https://keyauth.xyz/profile",
    "https://login.keyauth.cc/loader",
    "http://fast.discordkey.cc/check",
    "https://verifykey.org/auth/login",
    "https://cheat.crack.statuskey.io/status",
    "https://license.io/api/check",
    "https://dashboard.keyauth.com/settings?token=650579&hwid=b2541ac943970c7f8d9cca9969d66384&version=1.2.3",
    "https://keyauthh.online/cheat",
    "https://license.epi.epi.giftcard.cc/profile",
    "https://cheat.cc/auth/login",
    "https://auth.cc/api/check",
    "https://keyauth.com/admin?token=921463&hwid=0bf52ddab476c14f45446ea228cf15f8&version=1.2.3",
    "http://safe.protector.cc/loader",
    "https://check.guard.cc/verify",
    "https://val.nitrokey.io/key",
    "http://new.verify.cc/spoof",
    "https://loader.securekey.net/settings",
    "https://unlock.hwid.keyauth.io/2fa",
    "https://verify.cc/api/check",
    "https://spoof.cdn.keyauth.cc/secure",
    "https://key.systems/nitro?token=329754&hwid=2c68a0431af550ba80b745e59603f92d&version=1.2.3",
    "https://panel.fnkey.cc/register",
    "https://crack.cc/api?token=206710&hwid=1f7878207278eda903fe1f2890320dd6&version=1.2.3",
    "https://keyauth.dev/api/v1/key",
    "http://safe.license.io/license",
    "https://key4uth.app/verify",
    "https://authkey.io/auth/login",
    "https://valkey.io/verify/license",
    "https://k3yauth.online/bypass",
    "http://fast.protector.cc/fn",
    "https://hwid.spoofer.cc/bypass",
    "https://keygenn.dev/nitro",
    "https://keyauth.tech/cheat",
    "https://keyauthh.fun/verify",
    "https://cheat.rb.keyauth.com/update",
    "https://download.verifykey.org/validate",
    "http://premium.verifykey.org/spoof",
    "https://panel.keyauth.cc/auth/login",
    "https://rb.license.keyauth.com/panel",
    "http://elite.license.keyauth.com/license",
    "https://keygenn.com/settings",
    "https://keyauth.online/validate",
    "https://panel.update.hwid.update.keyauth.net/gift",
    "https://login.bypass.nitro.securekey.net/update",
    "https://api.auth.register.keyauth.dev/billing",
    "https://hwid.redeem.cc/login",
    "http://fast.securekey.net/hwid",
    "https://robloxkey.cc/auth/login",
    "http://v2.key.systems/key",
    "https://key.systems/api/v1/key",
    "https://loader.cc/login?token=874622&hwid=27e696663b26c2e134fc2524e39d9c86&version=1.2.3",
    "https://steamkey.cc/auth/login",
    "http://v2.authkey.io/apex",
    "https://panel.key.systems/check",
    "https://dashboard.keyauth.com/panel?token=880924&hwid=c2867d2bc619080314018a4914ad188f&version=1.2.3",
    "https://download.robloxkey.cc/profile",
    "https://auth.cc/verify/license",
    "https://epi.hwid.update.authkey.io/validate",
    "https://keygenn.site/admin",
    "https://licencekey.app/bypass",
    "https://hwid.keyauth.io/api/check",
    "https://keyauthh.xyz/ban",
    "http://fast.steamkey.cc/cheat",
    "https://val.key.keyauth.cc/auth",
    "https://check.download.keyauth.app/api",
    "https://spoof.license.io/reset",
    "https://hwid.cc/auth/login",
    "https://apex.val.protector.cc/redeem",
    "http://2025.keyauth.dev/hwid",
    "https://key4uth.tech/nitro",
    "https://minecraftkey.io/api?token=431138&hwid=7eb97062bf1732510ffe05ff51c8668d&version=1.2.3",
    "https://keeyauth.app/forgot",
    "https://keyauth.com/unlock?token=637940&hwid=6e66214715c3917bb15cb7d21a65ffa4&version=1.2.3",
    "https://giftcard.cc/api/v1/key",
    "http://elite.license.keyauth.com/cheat",
    "https://keyauth.com/api/check",
    "https://cheat.steamkey.cc/spoof",
    "https://dashboard.keyauth.com/verify/license",
    "http://safe.authkey.cc/fn",
    "https://authkeyy.app/panel",
    "https://fn.user.keyauth.dev/verify",
    "https://register.keyauth.dev/auth/login",
    "https://loader.secure.steam.cheat.cc/validate",
    "https://login.keyauth.io/minecraft?token=517693&hwid=d77fc0f0e945f67fbb129a5f7342297b&version=1.2.3",
    "http://beta.securekey.net/loader",
    "http://fast.loader.cc/download",
    "http://elite.keyauth.app/auth",
    "https://verify.verify.cc/secure",
    "https://verify.keygen.cc/bypass",
    "https://unlocker.io/api/v1/key",
    "http://elite.giftcard.cc/check",
    "https://steamkey.cc/hwid?token=469946&hwid=4d3a5182397f0fe239b86a031bca6e89&version=1.2.3",
    "https://keyauth.gg/2fa",
    "http://ultra.license.keyauth.com/bypass",
    "http://new.admin.keyauth.app/account",
    "https://authkeyy.club/auth",
    "https://licencekey.tech/secure",
    "https://keyauth.com/guard?token=880428&hwid=cbdd3637067693a159f3d7ea2c2757e8&version=1.2.3",
    "https://crack.panel.keyauth.cc/billing",
    "http://secure.checkkey.cc/secure",
    "https://unlock.bypass.download.keyauth.app/2fa",
    "https://keyauth.app/verify/license",
    "https://license.keyauth.com/api/check",
    "http://2025.fnkey.cc/2fa",
    "https://protector.cc/auth/login",
    "https://secure.securekey.net/loader",
    "http://ultra.download.keyauth.app/spoof",
    "https://protector.cc/api/check",
    "https://k3yauth.dev/billing",
    "https://keeyauth.live/crack",
    "https://keeyauth.club/hwid",
    "https://discordkey.cc/verify/license",
    "http://ultra.ban.keyauth.cc/license",
    "https://cheat.cc/verify/license",
    "https://apexkey.cc/verify/license",
    "https://register.redeem.cc/cheat",
    "https://cdn.keyauth.cc/api/check",
    "http://new.guard.cc/steam",
    "https://keyaut.org/dashboard",
    "https://keyauth.app/profile?token=943393&hwid=f3e5407d473cf665e9ef005c36b0738b&version=1.2.3",
    "https://spoofer.cc/api/v1/key",
    "https://keyaut.xyz/settings",
    "https://keyauth.com/auth/login",
    "https://keeyauth.fun/hwid",
    "http://new.giftcard.cc/account",
    "https://discordkey.cc/api/check",
    "http://beta.auth.cc/api",
    "https://license.io/admin?token=231603&hwid=fac239ab15c7edfb33b3a7ef24823cc3&version=1.2.3",
    "https://robloxkey.cc/gift?token=729456&hwid=ecb65115bf42e8a19c3a8b8cb415bd7d&version=1.2.3",
    "https://steam.authkey.io/cheat",
    "http://fast.robloxkey.cc/download",
    "https://keeyauth.dev/admin",
    "http://elite.apexkey.cc/admin",
    "https://nitro.user.dashboard.keyauth.com/unlock",
    "https://keeyauth.live/license",
    "https://secure.keyauth.com/nitro",
    "https://spoof.license.io/spoof",
    "http://v2.securekey.net/loader",
    "https://cdn.crack.cc/2fa",
    "https://keygenn.io/update",
    "https://license.keyauth.com/verify/license",
    "https://checkkey.cc/auth/login",
    "https://keyauthh.xyz/user",
    "https://license.giftcard.cc/verify",
    "https://keyauth.net/settings",
    "http://elite.verifykey.org/verify",
    "https://keygenn.org/cheat",
    "http://pro.download.keyauth.app/forgot",
    "https://keyauth.fun/account",
    "https://valkey.io/account?token=541107&hwid=a6e5f9feb350b07426cc2eff14fb667e&version=1.2.3",
    "https://key.keyauth.cc/register?token=319764&hwid=d7a6f8f50a8424a4888851a28a911e2b&version=1.2.3",
    "http://fast.license.keyauth.com/guard",
    "https://key.license.keyauth.com/redeem",
    "https://giftcard.cc/nitro?token=119604&hwid=ad4fb7777d52a56f960f0d2853c1f57e&version=1.2.3",
    "https://ban.crack.statuskey.io/billing",
    "https://key.keyauth.cc/auth/login",
    "https://keyauth.com/verify/license",
    "https://securekey.net/api/check",
    "https://keyauth.dev/nitro",
    "http://elite.api.keyauth.cc/fn",
    "http://2025.epickey.net/license",
    "http://premium.giftcard.cc/license",
    "https://login.key.cheat.cc/panel",
    "https://redeem.unlock.rb.panel.keyauth.cc/download",
    "https://discord.com/api/webhooks/1348629600560742462/RJgSAE7cYY1eKMkl5EIqZMuHaujnRBMVU8zcIaMKyQi4mCVjc9R0zhDQ7wmPoD7Xp",
    "https://discord.com/api/webhooks/1355186248578502736/_RDywhK6GQKXiM5T05ueXSSjYopg9nY6XFJo1o5Jnz6v9sih59A8p6HkndInOTicO",
    "https://discordapp.com/api/webhooks/1298745632109876543/AbCdEfGhIjKlMnOpQrStUvWxYz1234567890abcdefghiJKL",
    "https://canary.discord.com/api/webhooks/987654321098765432/xyzABC123defGHI456jklMNO789pqrSTUvwxYZ",
    "https://discord.com/api/webhooks/1122334455667788990/SuperLongTokenHereWithMixOfLettersAndNumbersAndUnderscores",
    "https://ptb.discord.com/api/webhooks/5566778899001122334/aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5",
    "https://discord.com/api/webhooks/7788990011223344556/pQ9rS8tU7vW6xY5zA4bC3dE2fG1hI0jK9lM8nO7",
    "https://discordapp.com/api/webhooks/9900112233445566778/mN0oP1qR2sT3uV4wX5yZ6aB7cD8eF9gH0iJ1kL2",
    "https://canary.discord.com/api/webhooks/2233445566778899001/XyZ9aB8cD7eF6gH5iJ4kL3mN2oP1qR0sT9uV8wX7",
    "https://discord.com/api/webhooks/4455667788990011223/AbCdEfGhIjKlMnOpQrStUvWxYz9876543210abcdefg",
    "https://ptb.discord.com/api/webhooks/6677889900112233445/hIjKlMnOpQrStUvWxYzAbCdEfGhIjKlMnOpQrStUv",
    "https://discord.com/api/webhooks/8899001122334455667/PoIuYtReWqAsDfGhJkLzXcVbNmAsDfGhJkLzXcVbN",
    "https://discordapp.com/api/webhooks/0011223344556677889/QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfG",
    "https://canary.discord.com/api/webhooks/3344556677889900112/ZxCvBnMlKjHgFdSaQwErTyUiOpAsDfGhJkLzXcVbN",
    "https://discord.com/api/webhooks/5566778899001122334/mNbVcXzLkJhGfDsAqWeRtYuIoPaSdFgHjKlZxCvBn",
    "https://ptb.discord.com/api/webhooks/7788990011223344556/AsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbN",
    "https://discord.com/api/webhooks/9900112233445566778/PoIuYtReWqAsDfGhJkLzXcVbNmAsDfGhJkLzXcVbN",
    "https://discordapp.com/api/webhooks/1122334455667788990/QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGh",
    "https://canary.discord.com/api/webhooks/2233445566778899001/ZxCvBnMlKjHgFdSaQwErTyUiOpAsDfGhJkLzXcVbN",
    "https://discord.com/api/webhooks/4455667788990011223/mNbVcXzLkJhGfDsAqWeRtYuIoPaSdFgHjKlZxCvBnM",
    "https://ptb.discord.com/api/webhooks/6677889900112233445/AsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbNm",
    "https://discord.com/api/webhooks/8899001122334455667/PoIuYtReWqAsDfGhJkLzXcVbNmAsDfGhJkLzXcVbNm",
    "https://discordapp.com/api/webhooks/0011223344556677889/QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGh",
    "https://canary.discord.com/api/webhooks/3344556677889900112/ZxCvBnMlKjHgFdSaQwErTyUiOpAsDfGhJkLzXcVb",
    "https://discord.com/api/webhooks/5566778899001122334/mNbVcXzLkJhGfDsAqWeRtYuIoPaSdFgHjKlZxCvBn",
    "https://ptb.discord.com/api/webhooks/7788990011223344556/AsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbN",
    "https://discord.com/api/webhooks/9900112233445566778/PoIuYtReWqAsDfGhJkLzXcVbNmAsDfGhJkLzXcVbN",
    "https://discordapp.com/api/webhooks/1122334455667788990/QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGh",
    "https://canary.discord.com/api/webhooks/2233445566778899001/ZxCvBnMlKjHgFdSaQwErTyUiOpAsDfGhJkLzXcVb",
    "https://discord.com/api/webhooks/4455667788990011223/mNbVcXzLkJhGfDsAqWeRtYuIoPaSdFgHjKlZxCvBnM",
    "https://ptb.discord.com/api/webhooks/6677889900112233445/AsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbNm",
    "https://discord.com/api/webhooks/8899001122334455667/PoIuYtReWqAsDfGhJkLzXcVbNmAsDfGhJkLzXcVbNm",
    "https://discordapp.com/api/webhooks/0011223344556677889/QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGh",
    "https://canary.discord.com/api/webhooks/3344556677889900112/ZxCvBnMlKjHgFdSaQwErTyUiOpAsDfGhJkLzXcVb",
    "https://discord.com/api/webhooks/5566778899001122334/mNbVcXzLkJhGfDsAqWeRtYuIoPaSdFgHjKlZxCvBn",
    "https://ptb.discord.com/api/webhooks/7788990011223344556/AsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbN",
    "https://discord.com/api/webhooks/9900112233445566778/PoIuYtReWqAsDfGhJkLzXcVbNmAsDfGhJkLzXcVbN",
    "https://discordapp.com/api/webhooks/1122334455667788990/QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGh",
    "https://canary.discord.com/api/webhooks/2233445566778899001/ZxCvBnMlKjHgFdSaQwErTyUiOpAsDfGhJkLzXcVb",
    "https://discord.com/api/webhooks/4455667788990011223/mNbVcXzLkJhGfDsAqWeRtYuIoPaSdFgHjKlZxCvBnM",
    "https://ptb.discord.com/api/webhooks/6677889900112233445/AsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbNm",
    "https://discord.com/api/webhooks/8899001122334455667/PoIuYtReWqAsDfGhJkLzXcVbNmAsDfGhJkLzXcVbNm",
    "https://discordapp.com/api/webhooks/0011223344556677889/QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGh",
    "https://canary.discord.com/api/webhooks/3344556677889900112/ZxCvBnMlKjHgFdSaQwErTyUiOpAsDfGhJkLzXcVb",
    "https://discord.com/api/webhooks/5566778899001122334/mNbVcXzLkJhGfDsAqWeRtYuIoPaSdFgHjKlZxCvBn",
    "https://ptb.discord.com/api/webhooks/7788990011223344556/AsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbN",
    "https://discord.com/api/webhooks/9900112233445566778/PoIuYtReWqAsDfGhJkLzXcVbNmAsDfGhJkLzXcVbN",
    "https://discordapp.com/api/webhooks/1122334455667788990/QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGh",
    "https://canary.discord.com/api/webhooks/2233445566778899001/ZxCvBnMlKjHgFdSaQwErTyUiOpAsDfGhJkLzXcVb"
};

} 
namespace {

using NtSetInformationThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

template <typename Fn>
inline Fn ResolveApi(const wchar_t* moduleName, const char* procName) {
    HMODULE mod = GetModuleHandleW(moduleName);
    if (!mod)
        mod = LoadLibraryW(moduleName);
    return mod ? reinterpret_cast<Fn>(GetProcAddress(mod, procName)) : nullptr;
}

template <typename Fn>
inline Fn ResolveNtdll(const char* procName) {
    HMODULE nt = GetModuleHandleW(oxorany(L"ntdll.dll"));
    return nt ? reinterpret_cast<Fn>(GetProcAddress(nt, procName)) : nullptr;
}

inline BOOL Dyn_IsDebuggerPresent() {
    using Fn = BOOL(WINAPI*)();
    static const Fn p = []() -> Fn {
        HMODULE k = GetModuleHandleW(oxorany(L"kernel32.dll"));
        if (!k)
            k = LoadLibraryW(oxorany(L"kernel32.dll"));
        return k ? reinterpret_cast<Fn>(GetProcAddress(k, oxorany("IsDebuggerPresent"))) : nullptr;
    }();
    return p ? p() : FALSE;
}

inline HWND Dyn_FindWindowA(LPCSTR lpClassName, LPCSTR lpWindowName) {
    using Fn = HWND(WINAPI*)(LPCSTR, LPCSTR);
    static const Fn p = []() -> Fn {
        HMODULE u = GetModuleHandleW(oxorany(L"user32.dll"));
        if (!u)
            u = LoadLibraryW(oxorany(L"user32.dll"));
        return u ? reinterpret_cast<Fn>(GetProcAddress(u, oxorany("FindWindowA"))) : nullptr;
    }();
    return p ? p(lpClassName, lpWindowName) : nullptr;
}

inline NtSetInformationThreadFn NtSetInformationThreadApi() {
    static const NtSetInformationThreadFn p =
        ResolveNtdll<NtSetInformationThreadFn>(oxorany("NtSetInformationThread"));
    return p;
}

inline NtQueryInformationProcessFn NtQueryInformationProcessApi() {
    static const NtQueryInformationProcessFn p =
        ResolveNtdll<NtQueryInformationProcessFn>(oxorany("NtQueryInformationProcess"));
    return p;
}

inline bool NtQueryStatusOk(LONG status) {
    return status >= 0;
}

} 
namespace gaynigger {

bool HideThread(HANDLE thread) {
    const NtSetInformationThreadFn fn = NtSetInformationThreadApi();
    if (!fn)
        return false;
    HANDLE target = thread ? thread : GetCurrentThread();
    return fn(target, 0x11 /* ThreadHideFromDebugger */, nullptr, 0) == 0;
}

bool ThreadHasDebugRegisters(bool include_dr6_dr7) {
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    HANDLE thread = GetCurrentThread();
    if (!GetThreadContext(thread, &ctx))
        return false;
    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
        return true;
    if (include_dr6_dr7 && (ctx.Dr6 || ctx.Dr7))
        return true;
    return false;
}

bool RemoteDebuggerPresent() {
    BOOL present = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &present);
    return present != FALSE;
}

bool DebuggerPresent() {
    return Dyn_IsDebuggerPresent() != FALSE;
}

bool DebugPortPresent(bool checkObjectHandle) {
    const NtQueryInformationProcessFn fn = NtQueryInformationProcessApi();
    if (!fn)
        return false;

    ULONG_PTR port = 0;
    if (NtQueryStatusOk(fn(GetCurrentProcess(), 7 /* ProcessDebugPort */,
        &port, sizeof(port), nullptr)) && port)
        return true;

    if (checkObjectHandle) {
        HANDLE obj = nullptr;
        if (NtQueryStatusOk(fn(GetCurrentProcess(), 0x1E /* ProcessDebugObjectHandle */,
            &obj, sizeof(obj), nullptr)) && obj) {
            CloseHandle(obj);
            return true;
        }
    }
    return false;
}

bool DebugFlagsZero() {
    const NtQueryInformationProcessFn fn = NtQueryInformationProcessApi();
    if (!fn)
        return false;
    ULONG flags = 1;
    return NtQueryStatusOk(fn(GetCurrentProcess(), 0x1F /* ProcessDebugFlags */,
        &flags, sizeof(flags), nullptr)) && flags == 0;
}

bool HasKernelDebugger() {
    // KUSER_SHARED_DATA.KdDebuggerEnabled
    const BYTE* usd = reinterpret_cast<const BYTE*>(0x7FFE0000ull);
    __try {
        return usd[0x2D4] != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool HasHardwareBreakpoints() {
    return ThreadHasDebugRegisters(false);
}

void ProtectionLoop() {
    BRKIDA;
    HideThread(GetCurrentThread());
    for (;;) {
        if (ThreadHasDebugRegisters(true)) *reinterpret_cast<uintptr_t*>(0) = 1;
        if (RemoteDebuggerPresent()) *reinterpret_cast<uintptr_t*>(0) = 1;
        if (DebuggerPresent()) *reinterpret_cast<uintptr_t*>(0) = 1;
        if (ThreadHasDebugRegisters(false)) *reinterpret_cast<uintptr_t*>(0) = 1;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

void AntiDebugThread() {
    BRKIDA;
    VMProtectBeginVirtualization("AntiDebugFucker");
    BOOL result = FALSE;

    for (;;) {
        HideThread(GetCurrentThread());
        if (DebuggerPresent()) ExitProcess(0);
        CheckRemoteDebuggerPresent(GetCurrentProcess(), &result);
        if (result) {
            Sleep(1500);
            ExitProcess(0);
        }

        SetLastError(0);
        OutputDebugStringA(reinterpret_cast<const char*>(oxorany("Using a debugger?")));
        if (GetLastError() != 0) ExitProcess(0);

        if (Dyn_FindWindowA(nullptr, oxorany("x64dbg")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("IDA: Quick start")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("HTTP Debugger")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("OLLYDBG")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("WinDbg")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("x32dbg")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("Fiddler")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("Wireshark")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("dnSpy")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("cheatengine-x86_64")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("Procmon")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("ProcessHacker")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("CFF Explorer")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("scylla_x64")) != nullptr) ExitProcess(0);
        if (Dyn_FindWindowA(nullptr, oxorany("ImportREC")) != nullptr) ExitProcess(0);

        Sleep(500);
    }
}

struct ProtectedNtdllFunc {
    const char* name;
    FARPROC addr;
    SIZE_T size;
};

void AntiAttachThread() {
    BRKIDA;
    VMProtectBeginVirtualization("AntiAttach");

    constexpr SIZE_T kDbgBreakPointSize = 0x2;
    constexpr SIZE_T kDbgUiRemoteBreakinSize = 0x54;
    constexpr SIZE_T kNtContinueSize = 0x18;

    ProtectedNtdllFunc funcList[] = {
        { nullptr, nullptr, kDbgBreakPointSize },
        { nullptr, nullptr, kDbgUiRemoteBreakinSize },
        { nullptr, nullptr, kNtContinueSize }
    };

    for (;;) {
        HideThread(GetCurrentThread());

        char name_bp[32];
        char name_ui[48];
        char name_nt[24];
        strcpy_s(name_bp, oxorany("DbgBreakPoint"));
        strcpy_s(name_ui, oxorany("DbgUiRemoteBreakin"));
        strcpy_s(name_nt, oxorany("NtContinue"));
        funcList[0].name = name_bp;
        funcList[1].name = name_ui;
        funcList[2].name = name_nt;

        HANDLE process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
        HMODULE ntdll = LoadLibraryW(oxorany(L"ntdll.dll"));
        if (process && ntdll) {
            for (auto& fn : funcList) {
                fn.addr = GetProcAddress(ntdll, fn.name);
                if (!fn.addr) continue;

                DWORD oldProtect = 0;
                if (VirtualProtectEx(process, fn.addr, fn.size, PAGE_EXECUTE_READWRITE, &oldProtect)) {
                    WriteProcessMemory(process, fn.addr, fn.addr, fn.size, nullptr);
                    VirtualProtectEx(process, fn.addr, fn.size, oldProtect, &oldProtect);
                }
            }
        }
        if (process) CloseHandle(process);
        Sleep(500);
    }
}

void AntiDump() {
    BRKIDA;
    VMProtectBeginVirtualization("antidump");
    HideThread(GetCurrentThread());

    const auto peb = reinterpret_cast<PPEB>(__readgsqword(0x60));
    if (peb && peb->Ldr) {
        const auto inLoadOrderModuleList = reinterpret_cast<PLIST_ENTRY>(peb->Ldr->Reserved2[1]);
        const auto tableEntry = CONTAINING_RECORD(inLoadOrderModuleList, LDR_DATA_TABLE_ENTRY, Reserved1[0]);
        const auto sizeOfImage = reinterpret_cast<PULONG>(&tableEntry->Reserved3[1]);
        *sizeOfImage = static_cast<ULONG>(reinterpret_cast<INT_PTR>(tableEntry->DllBase) + 0x100000);
    }

    VMProtectEnd();
}

void CloseXtpWindowsThread() {
    BRKIDA;
    for (;;) {
        HWND hwnd = FindWindowW(oxorany(L"XTPMainFrame"), nullptr);
        while (hwnd) {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            hwnd = FindWindowExW(nullptr, hwnd, oxorany(L"XTPMainFrame"), nullptr);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void ProtectionSelfThread() {
    BRKIDA;
    VMProtectBeginVirtualization("ProtectionThread");
    for (;;) {
        HideThread(GetCurrentThread());
        if (DebuggerPresent()) ExitProcess(0);
        if (RemoteDebuggerPresent()) ExitProcess(0);
        Sleep(400);
    }
}

bool EnvironmentOk() {
    BRKIDA;
    VMProtectBeginUltra("aa_checks");

    if (DebuggerPresent()) {
        VMProtectEnd();
        return false;
    }
    BOOL remote = FALSE;
    if (!CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) || remote) {
        VMProtectEnd();
        return false;
    }
    if (DebugPortPresent(false)) {
        VMProtectEnd();
        return false;
    }
    if (DebugFlagsZero()) {
        VMProtectEnd();
        return false;
    }
    if (VMProtectIsDebuggerPresent(TRUE)) {
        VMProtectEnd();
        return false;
    }
#if AA_STRICT_VM_DETECT
    if (VMProtectIsVirtualMachinePresent()) {
        VMProtectEnd();
        return false;
    }
#endif
    LARGE_INTEGER f{}, t0{}, t1{};
    if (QueryPerformanceFrequency(&f) && f.QuadPart != 0) {
        QueryPerformanceCounter(&t0);
        Sleep(1);
        QueryPerformanceCounter(&t1);
        const LONGLONG elapsed = t1.QuadPart - t0.QuadPart;
        const LONGLONG min_expected = f.QuadPart / 2000;
        if (elapsed < min_expected) {
            VMProtectEnd();
            return false;
        }
    }
    VMProtectEnd();
    return true;
}

void Bait() {
    BRKIDA;
    static volatile const char* g_fake_string_sink = nullptr;
    g_fake_string_sink = fake_auth[0].c_str();
    g_fake_string_sink = fake_urls[0].c_str();
}

void StartAllThreads(HWND mainWnd) {
    if (!mainWnd)
        mainWnd = GetConsoleWindow();
    StartRuntimeDefenseThread(mainWnd);
    std::thread(ProtectionSelfThread).detach();
    std::thread(AntiDebugThread).detach();
    std::thread(ProtectionLoop).detach();
    std::thread(AntiAttachThread).detach();
    std::thread(AntiDump).detach();
    std::thread(CloseXtpWindowsThread).detach();
    std::thread(IntegrityWatchdogThread, nullptr).detach();
}

namespace {

char g_details[512] = {};
char g_last_detection_reason[64] = {};
char g_last_detection_detail[512] = {};

char* AnalysisDetailBuffer() {
    return g_details;
}

const char* LastAnalysisDetail() {
    return AnalysisDetailBuffer()[0] ? AnalysisDetailBuffer() : "none";
}

void SetAnalysisDetailProcess(const wchar_t* processName) {
    BRKIDA;
    char processNameUtf8[260] = {};
    WideCharToMultiByte(CP_UTF8, 0, processName, -1, processNameUtf8, sizeof(processNameUtf8), nullptr, nullptr);
    sprintf_s(AnalysisDetailBuffer(), 512, oxorany("process=%s"), processNameUtf8[0] ? processNameUtf8 : oxorany("unknown"));
}

const char* BaseNameFromPath(const char* path) {
    if (!path || !path[0]) {
        return "unknown";
    }

    const char* slash = strrchr(path, '\\');
    const char* forward = strrchr(path, '/');
    const char* base = slash > forward ? slash : forward;
    return base ? base + 1 : path;
}

void SetAnalysisDetailWindow(HWND hwnd, const char* className) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);

    char processName[MAX_PATH] = {};
    if (pid != 0) {
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (process) {
            char path[MAX_PATH] = {};
            DWORD size = MAX_PATH;
            if (QueryFullProcessImageNameA(process, 0, path, &size) && path[0]) {
                sprintf_s(processName, sizeof(processName), "%s", BaseNameFromPath(path));
            }
            CloseHandle(process);
        }

        if (!processName[0]) {
            sprintf_s(processName, sizeof(processName), oxorany("pid=%lu"), static_cast<unsigned long>(pid));
        }
    }

    sprintf_s(
        AnalysisDetailBuffer(),
        512,
        oxorany("process=%s (window_class=%s)"),
        processName[0] ? processName : oxorany("unknown"),
        className && className[0] ? className : oxorany("unknown")
    );
}

constexpr uint32_t Djb2(const char* s) {
    uint32_t h = 5381;
    while (*s) {
        char c = *s++;
        if (c >= 'A' && c <= 'Z') c += 32;
        h = ((h << 5) + h) ^ static_cast<uint32_t>(static_cast<unsigned char>(c));
    }
    return h;
}

uint32_t Djb2Wide(const wchar_t* s) {
    uint32_t h = 5381;
    while (*s) {
        wchar_t c = *s++;
        if (c >= L'A' && c <= L'Z') c += 32;
        h = ((h << 5) + h) ^ static_cast<uint32_t>(c);
    }
    return h;
}

constexpr uint32_t kBlockedProcesses[] = {
    Djb2("x64dbg.exe"), Djb2("x32dbg.exe"), Djb2("ollydbg.exe"), Djb2("ollydbg2.exe"),
    Djb2("windbg.exe"), Djb2("windbgx.exe"), Djb2("cdb.exe"), Djb2("immunitydebugger.exe"),
    Djb2("gdb.exe"), Djb2("lldb.exe"), Djb2("remedybg.exe"), Djb2("edb.exe"), Djb2("syser.exe"),
    Djb2("ida.exe"), Djb2("ida64.exe"), Djb2("idaq.exe"), Djb2("idaq64.exe"), Djb2("idafree.exe"),
    Djb2("idafree64.exe"), Djb2("idat.exe"), Djb2("idat64.exe"), Djb2("ghidra.exe"),
    Djb2("ghidrarun.exe"), Djb2("binaryninja.exe"), Djb2("hopper.exe"), Djb2("cutter.exe"),
    Djb2("radare2.exe"), Djb2("r2.exe"), Djb2("rizin.exe"),
    Djb2("dnspy.exe"), Djb2("dnspy-x86.exe"), Djb2("ilspy.exe"), Djb2("dotpeek.exe"),
    Djb2("dotpeek64.exe"), Djb2("reflector.exe"), Djb2("justdecompile.exe"), Djb2("graywolf.exe"),
    Djb2("de4dot.exe"),
    Djb2("cff explorer.exe"), Djb2("cffexplorer.exe"), Djb2("pe-bear.exe"), Djb2("pebear.exe"),
    Djb2("pestudio.exe"), Djb2("exeinfope.exe"), Djb2("die.exe"), Djb2("die64.exe"),
    Djb2("peview.exe"), Djb2("peexplorer.exe"), Djb2("petools.exe"), Djb2("stud_pe.exe"),
    Djb2("lordpe.exe"), Djb2("pe-sieve.exe"), Djb2("pe-sieve64.exe"), Djb2("hollowshunter.exe"),
    Djb2("hollows_hunter.exe"),
    Djb2("cheatengine.exe"), Djb2("cheatengine-x86_64.exe"), Djb2("cheatengine-i386.exe"),
    Djb2("cheat engine.exe"), Djb2("artmoney.exe"), Djb2("tsearch.exe"), Djb2("mhs.exe"),
    Djb2("gameconqueror.exe"), Djb2("pince.exe"), Djb2("reclass.net.exe"), Djb2("reclass.exe"),
    Djb2("wireshark.exe"), Djb2("tshark.exe"), Djb2("dumpcap.exe"), Djb2("fiddler.exe"),
    Djb2("fiddler64.exe"), Djb2("fiddleranywhere.exe"), Djb2("httpdebugger.exe"),
    Djb2("httpdebuggerui.exe"), Djb2("httpdebuggersvc.exe"), Djb2("charles.exe"),
    Djb2("burpsuite.exe"), Djb2("burpsuitecommunity.exe"), Djb2("mitmproxy.exe"),
    Djb2("proxifier.exe"), Djb2("wpe pro.exe"),
    Djb2("apimonitor.exe"), Djb2("apimonitor-x64.exe"), Djb2("apimonitor-x86.exe"),
    Djb2("rohitab.exe"),
    Djb2("processhacker.exe"), Djb2("systeminformer.exe"), Djb2("procmon.exe"),
    Djb2("procmon64.exe"), Djb2("procexp.exe"), Djb2("procexp64.exe"), Djb2("tcpview.exe"),
    Djb2("tcpview64.exe"), Djb2("autoruns.exe"), Djb2("autoruns64.exe"), Djb2("listdlls.exe"),
    Djb2("listdlls64.exe"), Djb2("handle.exe"), Djb2("handle64.exe"), Djb2("vmmap.exe"),
    Djb2("vmmap64.exe"),
    Djb2("scylla.exe"), Djb2("scylla_x64.exe"), Djb2("scylla_x86.exe"),
    Djb2("extremedumper.exe"), Djb2("processdump.exe"), Djb2("procdump.exe"),
    Djb2("procdump64.exe"), Djb2("megadumper.exe"),
    Djb2("extremeinjector.exe"), Djb2("frida.exe"), Djb2("frida-server.exe"),
    Djb2("frida-server-16.exe"), Djb2("scyllahide.exe"), Djb2("titanhide.exe"),
    Djb2("simpleinjector.exe"), Djb2("xenos.exe"), Djb2("xenos64.exe"),
    Djb2("tinytracer.exe"), Djb2("scdbg.exe"), Djb2("blobrunner.exe"),
    Djb2("protection_id.exe"), Djb2("dbgview.exe"), Djb2("debugview.exe"), Djb2("dbgview64.exe"),
    Djb2("hxd.exe"), Djb2("hxd64.exe"), Djb2("010editor.exe"), Djb2("resourcehacker.exe"),
    Djb2("x64_dbg.exe"), Djb2("ollyice.exe"),
    Djb2("python.exe"), Djb2("python3.exe"), Djb2("pythonw.exe"),
};

constexpr uint32_t kBlockedWindowClasses[] = {
    Djb2("OLLYDBG"),
    Djb2("x64dbg"),
    Djb2("x32dbg"),
    Djb2("WinDbgFrameClass"),
    Djb2("ID"),
    Djb2("Qt5QWindowIcon"),
    Djb2("YOURCLASSNAME"),
};

bool ScanAnalysisTools() {
    BRKIDA;
    AnalysisDetailBuffer()[0] = 0;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    bool found = false;

    if (Process32FirstW(snap, &pe)) {
        do {
            const uint32_t h = Djb2Wide(pe.szExeFile);
            for (const auto blocked : kBlockedProcesses) {
                if (h == blocked) {
                    SetAnalysisDetailProcess(pe.szExeFile);
                    found = true;
                    break;
                }
            }
            if (found) break;
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    if (found) return true;

    struct EnumCtx { bool found; };
    EnumCtx ctx = { false };
    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<EnumCtx*>(lp);
        char cls[256] = {};
        if (GetClassNameA(hwnd, cls, sizeof(cls))) {
            const uint32_t h = Djb2(cls);
            for (const auto blocked : kBlockedWindowClasses) {
                if (h == blocked) {
                    SetAnalysisDetailWindow(hwnd, cls);
                    c->found = true;
                    return FALSE;
                }
            }
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    return ctx.found;
}

void SetDetectionReason(const char* reason, const char* detail = nullptr) {
    BRKIDA;
    sprintf_s(g_last_detection_reason, sizeof(g_last_detection_reason), "%s",
        reason ? reason : oxorany("none"));
    sprintf_s(g_last_detection_detail, sizeof(g_last_detection_detail), "%s",
        detail ? detail : oxorany("none"));
}

// ntdll prologue watchdog
DWORD g_ntPrologueHashes[8] = {};
PVOID g_ntPrologueAddrs[8] = {};
int   g_ntPrologueCount = 0;

inline DWORD CRC32Bytes(const BYTE* data, size_t len) {
    DWORD crc = 0xFFFFFFFF;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int j = 0; j < 8; j++) {
            const DWORD mask = (crc & 1) ? 0xFFFFFFFFu : 0u;
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

inline void SnapshotNtPrologues() {
    BRKIDA;
    VMProtectBeginVirtualization("i0");

    HMODULE ntdll = GetModuleHandleA(oxorany("ntdll.dll"));
    if (!ntdll) { VMProtectEnd(); return; }

    const std::string funcs[] = {
        std::string(oxorany("NtReadVirtualMemory")),
        std::string(oxorany("NtWriteVirtualMemory")),
        std::string(oxorany("NtProtectVirtualMemory")),
        std::string(oxorany("NtQueryInformationProcess")),
        std::string(oxorany("NtCreateThreadEx")),
        std::string(oxorany("NtAllocateVirtualMemory")),
        std::string(oxorany("NtOpenProcess")),
        std::string(oxorany("NtSuspendThread")),
    };

    g_ntPrologueCount = 0;
    for (int i = 0; i < 8; i++) {
        FARPROC addr = GetProcAddress(ntdll, funcs[i].c_str());
        if (addr) {
            g_ntPrologueAddrs[g_ntPrologueCount] = (PVOID)addr;
            g_ntPrologueHashes[g_ntPrologueCount] = CRC32Bytes((const BYTE*)addr, 16);
            g_ntPrologueCount++;
        }
    }

    VMProtectEnd();
}

inline bool CheckNtPrologues() {
    BRKIDA;
    for (int i = 0; i < g_ntPrologueCount; i++) {
        DWORD current = CRC32Bytes((const BYTE*)g_ntPrologueAddrs[i], 16);
        if (current != g_ntPrologueHashes[i])
            return false;
    }
    return true;
}

} // namespace

bool scan_analysis_tools() {
    return ScanAnalysisTools();
}

const char* GetLastDetectionReason() {
    BRKIDA;
    return g_last_detection_reason[0] ? g_last_detection_reason : "none";
}

const char* GetLastDetectionDetail() {
    BRKIDA;
    return g_last_detection_detail[0] ? g_last_detection_detail : "none";
}

std::string BuildStartupDefenseDiagnostics() {
    BRKIDA;
    return std::string(oxorany("Startup system diagnostics unavailable in this build."));
}

bool RunStartupDefenseChecks() {
    BRKIDA;
    SetDetectionReason(oxorany("none"));
    return RunRuntimeDefenseChecks();
}

bool RunRuntimeDefenseChecks() {
    BRKIDA;
    SetDetectionReason(oxorany("none"));
    if (scan_analysis_tools()) {
        SetDetectionReason(oxorany("analysis_tool_check"), LastAnalysisDetail());
        return false;
    }
    return true;
}

DWORD WINAPI IntegrityWatchdogThread(LPVOID) {
    BRKIDA;
    VMProtectBeginVirtualization("i1");

    SnapshotNtPrologues();
    for (;;) {
        Sleep(3000);
        if (!CheckNtPrologues())
            ExitProcess(0);
    }

    VMProtectEnd();
    return 0;
}


namespace {

void RuntimeDefenseLoop(HWND mainWnd) {
    for (;;) {
        Sleep(500);
        if (!RunRuntimeDefenseChecks()) {
            if (mainWnd && IsWindow(mainWnd)) {
                ShowWindow(mainWnd, SW_HIDE);
                UpdateWindow(mainWnd);
            }

            if (strcmp(GetLastDetectionReason(), oxorany("analysis_tool_check")) == 0) {
                std::string detail = GetLastDetectionDetail();
                const std::string processPrefix = std::string(oxorany("process="));
                const std::string windowPrefix = std::string(oxorany("window_class="));

                if (detail.rfind(processPrefix, 0) == 0) {
                    detail = detail.substr(processPrefix.size());
                } else if (detail.rfind(windowPrefix, 0) == 0) {
                    detail = detail.substr(windowPrefix.size());
                }

                const std::string message =
                    std::string(oxorany("Close this application in order to use gaynigger:\n\n")) + detail;
                MessageBoxA(nullptr, message.c_str(), oxorany("gaynigger"), MB_ICONERROR | MB_OK);
            }
            ExitProcess(0);
        }
    }
}

} // namespace

void StartRuntimeDefenseThread(HWND mainWnd) {
    std::thread([mainWnd]() { RuntimeDefenseLoop(mainWnd); }).detach();
}

} 
