%% Copyright (c) 2021-2026 Guilherme Andrade
%%
%% Permission is hereby granted, free of charge, to any person obtaining a
%% copy  of this software and associated documentation files (the "Software"),
%% to deal in the Software without restriction, including without limitation
%% the rights to use, copy, modify, merge, publish, distribute, sublicense,
%% and/or sell copies of the Software, and to permit persons to whom the
%% Software is furnished to do so, subject to the following conditions:
%%
%% The above copyright notice and this permission notice shall be included in
%% all copies or substantial portions of the Software.
%%
%% THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
%% IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
%% FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
%% AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
%% LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
%% FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
%% DEALINGS IN THE SOFTWARE.

-module(tls_certificate_check_cross_signing_SUITE).
-compile(export_all).

-include_lib("common_test/include/ct.hrl").
-include_lib("public_key/include/public_key.hrl").
-include_lib("stdlib/include/assert.hrl").

%% ------------------------------------------------------------------
%% Macros
%% ------------------------------------------------------------------

-define(PEMS_PATH, "../../../../test/cross_signing").

-define(REPEAT_N, 20).

%% ------------------------------------------------------------------
%% Setup
%% ------------------------------------------------------------------

all() ->
    [{group, GroupName} || {GroupName, _Options, _TestCases} <- groups()].

groups() ->
    [{individual_tests, [{repeat, ?REPEAT_N}, shuffle], test_names()}].

test_names() ->
    [
        good_chain_with_expired_root_test,
        bad_chain_with_expired_root_test,
        redated_expired_root_test,
        root_from_before_2000_test,
        cross_signing_with_one_recognized_ca_test,
        cross_signing_with_one_other_recognized_ca_test
    ].

init_per_testcase(_TestConfig, Config) ->
    {ok, _} = application:ensure_all_started(tls_certificate_check),
    Config.

end_per_testcase(_TestConfig, _Config) ->
    ok = application:stop(tls_certificate_check).

%% ------------------------------------------------------------------
%% Test Cases
%% ------------------------------------------------------------------

good_chain_with_expired_root_test(_Config) ->
    tls_certificate_check_test_utils:connect(
        ?PEMS_PATH,
        "good_ca_store_for_expiry.pem",
        chain,
        "localhost_chain_for_expiry.pem",
        fun({ok, Socket}) ->
            ssl:close(Socket)
        end
    ).

-ifdef(EXPIRED_CAs_ARE_CONSIDERED_VALID).

-ifdef(FLAKY_CROSS_SIGNING_VALIDATION).
bad_chain_with_expired_root_test(_Config) ->
    {skip, "This test fails non-deterministically on the present OTP version"}.
-else.
bad_chain_with_expired_root_test(_Config) ->
    tls_certificate_check_test_utils:connect(
        ?PEMS_PATH,
        "bad_ca_store_for_expiry.pem",
        chain,
        "localhost_chain_for_expiry.pem",
        fun({ok, Socket}) ->
            ssl:close(Socket)
        end
    ).
% ifdef(FLAKY_CROSS_SIGNING_VALIDATION
-endif.

% ifdef(EXPIRED_CAs_ARE_CONSIDERED_VALID)
-else.
bad_chain_with_expired_root_test(_Config) ->
    tls_certificate_check_test_utils:connect(
        ?PEMS_PATH,
        "bad_ca_store_for_expiry.pem",
        chain,
        "localhost_chain_for_expiry.pem",
        fun({error, {tls_alert, {certificate_expired, _}}}) ->
            ok
        end
    ).

% -ifdef(EXPIRED_CAs_ARE_CONSIDERED_VALID)
-endif.

redated_expired_root_test(Config) ->
    % Anyone can change the dates in a copy of an expired root. That breaks its
    % signature, but `ssl' doesn't check the signature of a trusted root.
    [ExpiredCA] = read_certificates("CA_stores/bad_ca_store_for_expiry.pem"),
    RedatedCA = set_validity(ExpiredCA, "200101000000Z", "491231235959Z"),
    RedatedPem = public_key:pem_encode([{'Certificate', RedatedCA, not_encrypted}]),

    ChainPath = filename:join(?config(priv_dir, Config), "redated_expired_root_chain.pem"),
    {ok, ChainPem} = file:read_file(
        filename:join(?PEMS_PATH, "certificate_chains/localhost_chain_for_expiry.pem")
    ),
    ok = file:write_file(ChainPath, [ChainPem, RedatedPem]),

    tls_certificate_check_test_utils:connect(
        ?PEMS_PATH,
        "bad_ca_store_for_expiry.pem",
        chain,
        ChainPath,
        fun(Result) -> ?assertMatch({error, {tls_alert, _}}, Result) end
    ).

root_from_before_2000_test(_Config) ->
    [CA] = read_certificates("CA_stores/ca_store1_for_cross_signing.pem"),
    [_Leaf, _Intermediate, CrossSignedCA] =
        read_certificates("certificate_chains/localhost_chain_for_expiry.pem"),

    ok = tls_certificate_check:override_trusted_authorities([
        set_validity(CA, "980901120000Z", "491231235959Z")
    ]),
    ?assertEqual(
        {trusted_ca, CrossSignedCA},
        tls_certificate_check_shared_state:find_trusted_authority([CrossSignedCA])
    ).

cross_signing_with_one_recognized_ca_test(_Config) ->
    tls_certificate_check_test_utils:connect(
        ?PEMS_PATH,
        "ca_store1_for_cross_signing.pem",
        chain,
        "localhost_chain_for_cross_signing.pem",
        fun({ok, Socket}) ->
            ssl:close(Socket)
        end
    ).

-ifdef(FLAKY_CROSS_SIGNING_VALIDATION).
cross_signing_with_one_other_recognized_ca_test(_Config) ->
    {skip, "This test fails non-deterministically on the present OTP version"}.

-else.
cross_signing_with_one_other_recognized_ca_test(_Config) ->
    tls_certificate_check_test_utils:connect(
        ?PEMS_PATH,
        "ca_store2_for_cross_signing.pem",
        chain,
        "localhost_chain_for_cross_signing.pem",
        fun({ok, Socket}) ->
            ssl:close(Socket)
        end
    ).

% -ifdef(FLAKY_CROSS_SIGNING_VALIDATION)
-endif.

%% ------------------------------------------------------------------
%% Internal
%% ------------------------------------------------------------------

read_certificates(Path) ->
    {ok, Pem} = file:read_file(filename:join(?PEMS_PATH, Path)),
    [Der || {'Certificate', Der, not_encrypted} <- public_key:pem_decode(Pem)].

set_validity(Der, NotBefore, NotAfter) ->
    Certificate = public_key:pkix_decode_cert(Der, otp),
    #'OTPCertificate'{tbsCertificate = TbsCertificate} = Certificate,
    Validity = #'Validity'{notBefore = {utcTime, NotBefore}, notAfter = {utcTime, NotAfter}},
    public_key:pkix_encode(
        'OTPCertificate',
        Certificate#'OTPCertificate'{
            tbsCertificate = TbsCertificate#'OTPTBSCertificate'{validity = Validity}
        },
        otp
    ).
