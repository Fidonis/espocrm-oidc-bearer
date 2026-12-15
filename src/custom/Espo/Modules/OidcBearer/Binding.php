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

namespace Espo\Modules\OidcBearer;

use Espo\Core\Binding\Binder;
use Espo\Core\Binding\BindingProcessor;

/**
 * EspoCRM loads a module's binding after its own, so this replaces the user
 * provider of the browser sign-in (OIDC) with RoleUserProvider, which wraps
 * EspoCRM's default provider. Without the role settings it changes nothing.
 */
class Binding implements BindingProcessor
{
    public function process(Binder $binder): void
    {
        $binder
            ->for('Espo\\Core\\Authentication\\Oidc\\Login')
            ->bindImplementation(
                'Espo\\Core\\Authentication\\Oidc\\UserProvider',
                'Espo\\Modules\\OidcBearer\\Classes\\RoleUserProvider'
            );
    }
}
