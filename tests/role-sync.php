<?php
/*
 * Test of RoleUserProvider (user type and teams from the sign-in groups),
 * run inside the EspoCRM container by tests/run.sh as the web server user.
 * Prints one PASS/FAIL line per case and exits 1 on any failure.
 *
 * Copyright (C) 2026 Fidonis GmbH, AGPL-3.0-or-later (see LICENSE).
 */

declare(strict_types=1);

chdir('/var/www/html');
require_once 'bootstrap.php';

use Espo\Core\Application;
use Espo\Core\Authentication\Jwt\Token\Payload;
use Espo\Core\Authentication\Oidc\Login as OidcLogin;
use Espo\Core\Authentication\Oidc\UserProvider\UserInfo;
use Espo\Core\Utils\Config\ConfigWriter;
use Espo\Entities\User;
use Espo\Modules\OidcBearer\Classes\RoleUserProvider;
use Espo\ORM\EntityManager;

// The records of the test are prepared and read by the system user.
$app = new Application();
$app->setupSystemUser();
$em = $app->getContainer()->getByClass(EntityManager::class);

// The sign-in runs in an application of its own, in which nobody is signed in, as in
// a real request: a hook that needs the signed-in user fails here.
$factory = (new Application())->getInjectableFactory();

$fails = 0;
function check(string $name, mixed $want, mixed $got): void
{
    global $fails;
    $ok = $want === $got;
    if (!$ok) {
        $fails++;
    }
    printf("%-4s %-52s want %s got %s\n", $ok ? 'PASS' : 'FAIL', $name, json_encode($want), json_encode($got));
}

function team(EntityManager $em, string $name): string
{
    $team = $em->getRDBRepository('Team')->where(['name' => $name])->findOne() ?? $em->getNewEntity('Team');
    $team->set('name', $name);
    $em->saveEntity($team);
    return $team->getId();
}

function user(EntityManager $em, string $name, string $type, array $teams = []): void
{
    $user = $em->getRDBRepository('User')->where(['userName' => $name])->findOne() ?? $em->getNewEntity('User');
    $user->set(['userName' => $name, 'lastName' => $name, 'type' => $type, 'isActive' => true, 'teamsIds' => $teams]);
    $em->saveEntity($user);
}

function state(EntityManager $em, string $name): array
{
    $user = $em->getRDBRepository('User')->where(['userName' => $name])->findOne();
    $user->loadLinkMultipleField('teams');
    $teams = $user->getLinkMultipleIdList('teams');
    sort($teams);
    return [$user->get('type'), $teams];
}

$users = team($em, 'Role users');
$admins = team($em, 'Role admins');
$own = team($em, 'Operator team');
$ownAndUsers = [$own, $users];
sort($ownAndUsers);

$writer = $factory->create(ConfigWriter::class);
$writer->setMultiple([
    'oidcUsernameClaim' => 'preferred_username',
    'oidcGroupClaim' => 'groups',
    'oidcSync' => true,
    'oidcSyncTeams' => false,
    'oidcCreateUser' => true,
    'oidcAllowAdminUser' => true,
    'oidcRoleAdminGroup' => 'crm-admin',
    'oidcRoleTeams' => (object) [$users => 'crm-user', $admins => 'crm-admin'],
    'oidcRoleKeepUserNames' => ['Admin', 'keep.new', 'boss.test'],
]);
$writer->save();

// The binding: EspoCRM's OIDC sign-in gets this module's provider.
$login = $factory->create(OidcLogin::class);
$property = new ReflectionProperty(OidcLogin::class, 'userProvider');
check('sign-in uses RoleUserProvider', RoleUserProvider::class, get_class($property->getValue($login)));

$provider = $factory->create(RoleUserProvider::class);
$signIn = function (string $name, ?array $groups, array $extra = []) use ($provider): ?User {
    $claims = ['sub' => "s-$name", 'iss' => 'https://kc.example/realms/papaia', 'preferred_username' => $name] + $extra;
    if ($groups !== null) {
        $claims['groups'] = $groups;
    }
    return $provider->get(new UserInfo(Payload::fromRaw(json_encode($claims)), []));
};

user($em, 'rita.role', 'regular', [$own]);
$signIn('rita.role', ['crm-admin', 'crm-user']);
$both = [$own, $users, $admins];
sort($both);
check('grant: admin and both teams, own team kept', ['admin', $both], state($em, 'rita.role'));

$signIn('rita.role', ['crm-user']);
check('withdraw: regular again, admin team removed', ['regular', $ownAndUsers], state($em, 'rita.role'));

$signIn('rita.role', ['crm-user']);
check('repeated sign-in changes nothing', ['regular', $ownAndUsers], state($em, 'rita.role'));

user($em, 'alex.admin', 'admin', [$own]);
$signIn('alex.admin', null);
check('no group claim: left unchanged', ['admin', [$own]], state($em, 'alex.admin'));

$signIn('alex.admin', []);
check('empty group claim: withdrawn', ['regular', [$own]], state($em, 'alex.admin'));

// The break-glass account (oidcRoleKeepUserNames) is refused before EspoCRM's
// provider finds, syncs or creates a user: password sign-in only.
$adminBefore = $em->getRDBRepository('User')->where(['userName' => 'admin'])->findOne();
$adminName = [$adminBefore->get('lastName'), $adminBefore->get('emailAddress')];
foreach (['admin', 'Admin', 'ADMIN'] as $name) {
    check("break-glass sign-in as $name refused", null, $signIn($name, ['crm-admin'],
        ['family_name' => 'Intruder', 'email' => 'intruder@example.org'])?->getUserName());
}
$adminAfter = $em->getRDBRepository('User')->where(['userName' => 'admin'])->findOne();
check('break-glass admin not synced from the token', $adminName,
    [$adminAfter->get('lastName'), $adminAfter->get('emailAddress')]);
check('break-glass admin type unchanged', 'admin', state($em, 'admin')[0]);
check('kept name not created', null, $signIn('keep.new', ['crm-user']));
check('kept name: no user exists', null,
    $em->getRDBRepository('User')->where(['userName' => 'keep.new'])->findOne()?->getId());

// A team id of digits only becomes an integer array key in PHP.
$digits = '12345678901234567';
if (!$em->getEntityById('Team', $digits)) {
    $team = $em->getNewEntity('Team');
    $team->set(['id' => $digits, 'name' => 'Digits']);
    $em->saveEntity($team);
}
$writer->set('oidcRoleTeams', (object) [$digits => 'crm-user']);
$writer->save();
user($em, 'dora.digits', 'regular');
$signIn('dora.digits', ['crm-user']);
check('team id of digits only: granted', ['regular', [$digits]], state($em, 'dora.digits'));
$signIn('dora.digits', ['other']);
check('team id of digits only: withdrawn', ['regular', []], state($em, 'dora.digits'));
$writer->set('oidcRoleTeams', (object) [$users => 'crm-user', $admins => 'crm-admin']);
$writer->save();

$signIn('nina.new', ['crm-admin']);
$created = state($em, 'nina.new');
check('new user created as admin', 'admin', $created[0]);

$writer->set('oidcAllowAdminUser', false);
$writer->save();
user($em, 'paul.plain', 'regular');
$signIn('paul.plain', ['crm-admin']);
check('no promotion without oidcAllowAdminUser', 'regular', state($em, 'paul.plain')[0]);

$writer->setMultiple(['oidcAllowAdminUser' => true, 'oidcRoleAdminGroup' => null, 'oidcRoleTeams' => null]);
$writer->save();
$signIn('rita.role', ['crm-admin']);
check('without role settings nothing changes', ['regular', $ownAndUsers], state($em, 'rita.role'));

exit($fails > 0 ? 1 : 0);
