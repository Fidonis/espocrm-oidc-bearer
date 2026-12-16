<?php
/*
 * Settings and records for the browser sign-in cases of tests/run.sh: EspoCRM's
 * OIDC sign-in against the mock provider, two teams that follow a group, and
 * olga.old, a user with personal data that a sign-in must not touch.
 *
 * Copyright (C) 2026 Fidonis GmbH, AGPL-3.0-or-later (see LICENSE).
 */

declare(strict_types=1);

chdir('/var/www/html');
require_once 'bootstrap.php';

use Espo\Core\Application;
use Espo\Core\Utils\Config\ConfigWriter;
use Espo\ORM\EntityManager;

$app = new Application();
$app->setupSystemUser();
$em = $app->getContainer()->getByClass(EntityManager::class);

$reader = $em->getRDBRepository('Role')->where(['name' => 'Reader'])->findOne();
$personal = $em->createEntity('Role', ['name' => 'Personal role']);
// Reading accounts comes from the team's role only, so it shows the cached access table.
$users = $em->createEntity('Team', ['name' => 'CRM users', 'rolesIds' => [$reader->getId()]]);
$admins = $em->createEntity('Team', ['name' => 'CRM admins']);
$own = $em->createEntity('Team', ['name' => 'Own team']);

$address = fn (string $value, bool $primary) =>
    (object) ['emailAddress' => $value, 'primary' => $primary, 'optOut' => !$primary, 'invalid' => false];
$number = fn (string $value, bool $primary, string $type) =>
    (object) ['phoneNumber' => $value, 'primary' => $primary, 'type' => $type, 'optOut' => !$primary, 'invalid' => false];

$em->createEntity('User', [
    'userName' => 'olga.old',
    'lastName' => 'Olga',
    'type' => 'regular',
    'isActive' => true,
    'rolesIds' => [$personal->getId()],
    'teamsIds' => [$own->getId()],
    'teamsColumns' => (object) [$own->getId() => (object) ['role' => 'Lead']],
    'defaultTeamId' => $own->getId(),
    'emailAddressData' => [$address('olga@example.org', true), $address('olga.second@example.org', false)],
    'phoneNumberData' => [$number('+49301234567', true, 'Office'), $number('+49301234568', false, 'Mobile')],
]);

$writer = $app->getInjectableFactory()->create(ConfigWriter::class);
$writer->setMultiple([
    'authenticationMethod' => 'Oidc',
    'oidcClientId' => 'espocrm',
    'oidcClientSecret' => 'test-client-secret',
    'oidcTokenEndpoint' => 'http://provider:8000/token',
    'oidcAuthorizationPkce' => false,
    'oidcUsernameClaim' => 'preferred_username',
    'oidcGroupClaim' => 'groups',
    'oidcCreateUser' => true,
    // Off, so that the only save of an existing user is the one under test.
    'oidcSync' => false,
    'oidcSyncTeams' => false,
    'oidcAllowAdminUser' => true,
    'oidcRoleAdminGroup' => 'crm-admin',
    'oidcRoleTeams' => (object) [$users->getId() => 'crm-user', $admins->getId() => 'crm-admin'],
    'logger' => (object) ['path' => 'data/logs/espo.log', 'level' => 'INFO', 'rotation' => false],
]);
$writer->save();
