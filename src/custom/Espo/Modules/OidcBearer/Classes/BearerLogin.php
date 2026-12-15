<?php
/*
 * OidcBearer: sign in to the EspoCRM API with an OpenID Connect access token.
 * Copyright (C) 2026 Fidonis GmbH
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or (at your
 * option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License
 * for more details. You should have received a copy of the GNU Affero General
 * Public License along with this program. If not, see
 * <https://www.gnu.org/licenses/>.
 */

namespace Espo\Modules\OidcBearer\Classes;

use Espo\Core\Api\Request;
use Espo\Core\Authentication\Jwt\SignatureVerifiers\Rsa;
use Espo\Core\Authentication\Jwt\Token;
use Espo\Core\Authentication\Jwt\Validator;
use Espo\Core\Authentication\Login;
use Espo\Core\Authentication\Login\Data;
use Espo\Core\Authentication\Oidc\ConfigDataProvider as OidcConfig;
use Espo\Core\Authentication\Oidc\KeysProvider;
use Espo\Core\Authentication\Oidc\UserProvider\Sync;
use Espo\Core\Authentication\Oidc\UserProvider\UserRepository;
use Espo\Core\Authentication\Result;
use Espo\Core\Authentication\Result\FailReason;
use Espo\Core\Utils\Config;
use Espo\Core\Utils\Log;
use Throwable;

/**
 * API sign-in with the access token in the X-Oidc-Token header.
 *
 * The token must be an RS256-signed access token (claim `typ` = `Bearer`) of
 * the configured issuer, with exactly the configured audience and an expiry.
 * The signature is checked against the key set of EspoCRM's OIDC settings.
 * The method signs in the existing, active user named by the OIDC username
 * claim; for a service account token that is the user named after the service
 * account (`service-account-<client id>`), which the operator creates. It
 * creates and changes no user.
 *
 * This is a second check: the caller (a tool server) is expected to have run
 * the platform's full check chain (allowed clients and effects, revocations,
 * roles). Accept the header only on a port that the caller alone can reach.
 */
class BearerLogin implements Login
{
    public const NAME = 'OidcBearer';
    public const HEADER = 'X-Oidc-Token';

    private const ALGORITHM = 'RS256';
    private const TOKEN_TYPE = 'Bearer';
    private const TIME_LEEWAY = 30;

    public function __construct(
        private Config $config,
        private OidcConfig $oidcConfig,
        private KeysProvider $keysProvider,
        private Sync $sync,
        private UserRepository $userRepository,
        private Log $log,
    ) {}

    public function login(Data $data, Request $request): Result
    {
        $raw = $request->getHeader(self::HEADER);

        if (!$raw) {
            return Result::fail(FailReason::WRONG_CREDENTIALS);
        }

        $issuer = $this->config->get('oidcBearerIssuer');
        $audience = $this->config->get('oidcBearerAudience');
        $claim = $this->oidcConfig->getUsernameClaim();

        if (!is_string($issuer) || $issuer === '' || !is_string($audience) || $audience === '' || !$claim) {
            $this->log->error('OidcBearer: oidcBearerIssuer, oidcBearerAudience or oidcUsernameClaim not set.');

            return Result::fail(FailReason::ERROR);
        }

        try {
            $token = Token::create($raw);
            $payload = $token->getPayload();

            if ($token->getHeader()->getAlg() !== self::ALGORITHM) {
                return $this->reject('algorithm not allowed');
            }

            if ($token->getHeader()->get('crit') !== null) {
                return $this->reject('crit header');
            }

            if ($payload->get('typ') !== self::TOKEN_TYPE) {
                return $this->reject('not an access token');
            }

            // EspoCRM's validator accepts a token without exp; an access token must expire.
            if (!$payload->getExp()) {
                return $this->reject('no exp');
            }

            (new Validator(self::TIME_LEEWAY))->validate($token);

            if ($payload->getIss() !== $issuer) {
                return $this->reject('issuer mismatch');
            }

            if ($payload->getAud() !== [$audience]) {
                return $this->reject('audience mismatch');
            }

            if (!(new Rsa(self::ALGORITHM, $this->keysProvider->get()))->verify($token)) {
                return $this->reject('signature not verified');
            }
        } catch (Throwable $e) {
            return $this->reject(get_class($e) . ': ' . $e->getMessage());
        }

        $username = $payload->get($claim);

        if (!is_string($username) || $username === '') {
            return $this->reject('no username claim');
        }

        $user = $this->userRepository->findByUsername($this->sync->normalizeUsername($username));

        if (!$user || !$user->isActive()) {
            return Result::fail(FailReason::USER_NOT_FOUND);
        }

        $isAllowedAdmin = $user->isAdmin() && (bool) $this->config->get('oidcBearerAllowAdmin');

        if ($user->isSuperAdmin() || (!$user->isRegular() && !$isAllowedAdmin)) {
            return Result::fail(FailReason::DENIED);
        }

        // The break-glass account (oidcRoleKeepUserNames) signs in with its password only.
        $keep = $this->config->get('oidcRoleKeepUserNames');

        if (is_array($keep) && in_array(strtolower($user->getUserName() ?? ''),
            array_map(fn ($name) => is_string($name) ? strtolower($name) : null, $keep), true)) {
            $this->log->warning('OidcBearer: bearer sign-in refused for a user of oidcRoleKeepUserNames.');

            return Result::fail(FailReason::DENIED);
        }

        // The identity provider has handled any second factor.
        return Result::success($user)->withBypassSecondStep();
    }

    private function reject(string $reason): Result
    {
        $this->log->warning("OidcBearer: token rejected ({$reason}).");

        return Result::fail(FailReason::WRONG_CREDENTIALS);
    }
}
