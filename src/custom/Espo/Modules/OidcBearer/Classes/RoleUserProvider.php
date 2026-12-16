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

use Espo\Core\Acl\Cache\Clearer as AclCacheClearer;
use Espo\Core\Authentication\Oidc\ConfigDataProvider as OidcConfig;
use Espo\Core\Authentication\Oidc\UserProvider;
use Espo\Core\Authentication\Oidc\UserProvider\DefaultUserProvider;
use Espo\Core\Authentication\Oidc\UserProvider\Sync;
use Espo\Core\Authentication\Oidc\UserProvider\UserInfo;
use Espo\Core\Authentication\Oidc\UserProvider\UserRepository;
use Espo\Core\Utils\Config;
use Espo\Core\Utils\Log;
use Espo\Entities\User;

/**
 * Browser sign-in (OIDC): after EspoCRM's own provider found or created the
 * user, the user type and some teams follow the identity provider's groups.
 *
 * Settings (data/config.php), all optional; without them nothing changes:
 *   oidcRoleAdminGroup       a group that makes the user an administrator; a
 *                            user without it is made a regular user again.
 *                            Promotion needs oidcAllowAdminUser, or the next
 *                            sign-in of the new administrator would fail.
 *   oidcRoleTeams            {team id: group}: the user is put into the team
 *                            while the token carries the group and taken out
 *                            when it does not; every other team stays as it is
 *                            (EspoCRM's own team sync replaces all teams).
 *   oidcRoleKeepUserNames    user names that cannot sign in here at all (the
 *                            break-glass administrator): the sign-in is refused
 *                            before EspoCRM's provider finds, syncs or creates
 *                            the user, so the account is reachable by its
 *                            password only and an identity provider account
 *                            with the same name never becomes it.
 *
 * Only regular users and administrators are changed; super-admins and portal
 * users never. A token without the group claim at all (a mapper missing in the
 * identity provider) changes nothing: that is a configuration error, not a
 * withdrawal, and must not demote every administrator at their next sign-in.
 */
class RoleUserProvider implements UserProvider
{
    public function __construct(
        private DefaultUserProvider $defaultProvider,
        private OidcConfig $oidcConfig,
        private Config $config,
        private AclCacheClearer $aclCacheClearer,
        private Sync $sync,
        private UserRepository $userRepository,
        private Log $log,
    ) {}

    public function get(UserInfo $userInfo): ?User
    {
        if ($this->isKept($userInfo)) {
            return null;
        }

        $user = $this->defaultProvider->get($userInfo);

        if ($user && $this->isKeptName($user->getUserName())) {
            return null;
        }

        if ($user) {
            $this->apply($user, $userInfo);
        }

        return $user;
    }

    /**
     * True when the sign-in names a user of oidcRoleKeepUserNames, by the name in
     * the token (normalized like EspoCRM's provider) or by the user the database
     * finds for it (its comparison ignores case).
     */
    private function isKept(UserInfo $userInfo): bool
    {
        if ($this->keepNames() === []) {
            return false;
        }

        $claim = $this->oidcConfig->getUsernameClaim();
        $username = $claim ? $userInfo->get($claim) : null;

        if (!is_string($username) || $username === '') {
            // EspoCRM's provider refuses the sign-in with its own error.
            return false;
        }

        $normalized = $this->sync->normalizeUsername($username);

        if ($this->isKeptName($normalized)) {
            return true;
        }

        $found = $this->userRepository->findByUsername($normalized);

        return $found !== null && $this->isKeptName($found->getUserName());
    }

    private function isKeptName(?string $userName): bool
    {
        if ($userName === null || $userName === '') {
            return false;
        }

        if (!in_array(strtolower($userName), $this->keepNames(), true)) {
            return false;
        }

        $this->log->warning('OidcBearer: single sign-on refused for a user of oidcRoleKeepUserNames ("' .
            $userName . '"); this account signs in with its password only.');

        return true;
    }

    /**
     * @return string[] lower case
     */
    private function keepNames(): array
    {
        $keep = $this->config->get('oidcRoleKeepUserNames');

        if (!is_array($keep)) {
            return [];
        }

        $names = [];

        foreach ($keep as $name) {
            if (is_string($name) && $name !== '') {
                $names[] = strtolower($name);
            }
        }

        return $names;
    }

    private function apply(User $user, UserInfo $userInfo): void
    {
        $adminGroup = $this->config->get('oidcRoleAdminGroup');
        $adminGroup = is_string($adminGroup) && $adminGroup !== '' ? $adminGroup : null;
        $teams = $this->teamGroups();

        if ($adminGroup === null && $teams === []) {
            return;
        }

        if ($user->isSuperAdmin() || $user->isPortal() || (!$user->isRegular() && !$user->isAdmin())) {
            return;
        }

        $groups = $this->groups($userInfo);

        if ($groups === null) {
            $this->log->warning('OidcBearer: no group claim in the sign-in of user ' . $user->getId() .
                '; user type and teams left unchanged.');

            return;
        }

        $changed = false;

        if ($adminGroup !== null) {
            $wantAdmin = in_array($adminGroup, $groups, true);

            if ($wantAdmin && $user->isRegular() && $this->oidcConfig->allowAdminUser()) {
                $user->setType(User::TYPE_ADMIN);
                $changed = true;
            } elseif (!$wantAdmin && $user->isAdmin()) {
                $user->setType(User::TYPE_REGULAR);
                $changed = true;
            }
        }

        if ($teams !== []) {
            $user->loadLinkMultipleField('teams');
            $current = $user->getLinkMultipleIdList('teams');
            $wanted = $current;

            foreach ($teams as $teamId => $group) {
                $teamId = (string) $teamId;
                $wanted = array_values(array_diff($wanted, [$teamId]));

                if (in_array($group, $groups, true)) {
                    $wanted[] = $teamId;
                }
            }

            $sortedCurrent = $current;
            $sortedWanted = $wanted;
            sort($sortedCurrent);
            sort($sortedWanted);

            if ($sortedCurrent !== $sortedWanted) {
                $user->set('teamsIds', $wanted);
                $changed = true;
            }
        }

        if (!$changed) {
            return;
        }

        // Nobody is signed in yet, and some of EspoCRM's save hooks need the signed-in
        // user. EspoCRM's own OIDC repository saves without hooks, stores the teams and
        // reads the user again, so the values used below are the stored ones.
        $this->userRepository->save($user);
        // EspoCRM clears the cached access table only when a user is changed
        // through its API; here the next request must see the new type.
        $this->aclCacheClearer->clearForUser($user);
        $this->log->info('OidcBearer: user ' . $user->getId() . ' now ' . $user->getType() .
            ' with ' . count($user->getLinkMultipleIdList('teams')) . ' teams, from the sign-in groups.');
    }

    /**
     * @return array<int|string, string> team id => group
     */
    private function teamGroups(): array
    {
        $value = $this->config->get('oidcRoleTeams');

        if (!is_object($value) && (!is_array($value) || array_is_list($value))) {
            return [];
        }

        $result = [];

        // PHP turns an array key of digits only into an integer, and a team id may
        // consist of digits only: apply() turns the key back into a string.
        foreach ((array) $value as $teamId => $group) {
            if ((string) $teamId !== '' && is_string($group) && $group !== '') {
                $result[$teamId] = $group;
            }
        }

        return $result;
    }

    /**
     * @return ?string[] null when the token carries no group claim at all
     */
    private function groups(UserInfo $userInfo): ?array
    {
        $claim = $this->oidcConfig->getGroupClaim();

        if (!$claim) {
            return null;
        }

        $value = $userInfo->get($claim);

        if ($value === null) {
            return null;
        }

        if (is_string($value)) {
            return [$value];
        }

        if (!is_array($value)) {
            return [];
        }

        return array_values(array_filter($value, 'is_string'));
    }
}
