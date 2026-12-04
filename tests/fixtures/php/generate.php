<?php

// Writes the permission cache payloads that spatie/laravel-permission stores, for the cache tests.
//
//     php tests/fixtures/php/generate.php path/to/vendor/autoload.php
//
// The vendor directory needs laravel/framework and spatie/laravel-permission. Each scenario runs
// in its own process against an in-memory SQLite database.

use Illuminate\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Facade;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

$autoload = $argv[1] ?? exit("Usage: php generate.php path/to/vendor/autoload.php\n");
$scenarios = ['permissions' => 'default', 'permissions_teams' => 'teams', 'permissions_empty' => 'empty'];

if (! isset($argv[2])) {
    foreach ($scenarios as $file => $scenario) {
        $payload = shell_exec(implode(' ', array_map('escapeshellarg', [PHP_BINARY, __FILE__, $autoload, $scenario])));
        file_put_contents(__DIR__."/{$file}.txt", $payload);
    }

    exit;
}

require $autoload;

$vendor = dirname($autoload);
$scenario = $argv[2];

$permission = require $vendor.'/spatie/laravel-permission/config/permission.php';
$permission['teams'] = $scenario === 'teams';

$app = new Application(sys_get_temp_dir());
$app->instance('config', new Repository([
    'app' => ['env' => 'testing'],
    'auth' => [
        'defaults' => ['guard' => 'web'],
        'guards' => [
            'web' => ['driver' => 'session', 'provider' => 'users'],
            'admin' => ['driver' => 'session', 'provider' => 'users'],
        ],
        'providers' => ['users' => ['driver' => 'eloquent', 'model' => 'App\\Models\\User']],
    ],
    'database' => [
        'default' => 'sqlite',
        'connections' => ['sqlite' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']],
    ],
    'cache' => [
        'default' => 'array',
        'stores' => ['array' => ['driver' => 'array', 'serialize' => true]],
        'prefix' => '',
    ],
    'permission' => $permission,
]));
Facade::setFacadeApplication($app);
$app->register(Illuminate\Database\DatabaseServiceProvider::class);
$app->register(Illuminate\Cache\CacheServiceProvider::class);
$app->singleton(PermissionRegistrar::class);
$app->boot();

(require $vendor.'/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub')->up();

$registrar = $app->make(PermissionRegistrar::class);

if ($scenario === 'default') {
    $editArticles = Permission::create(['name' => 'edit-articles']);
    $editNews = Permission::create(['name' => 'edit-news']);
    Permission::create(['name' => 'edit-blog']);
    $adminPermission = Permission::create(['name' => 'admin-permission', 'guard_name' => 'admin']);

    $writer = Role::create(['name' => 'writer']);
    $editor = Role::create(['name' => 'editor']);
    Role::create(['name' => 'unused']);
    $admin = Role::create(['name' => 'admin', 'guard_name' => 'admin']);

    $editor->givePermissionTo($editNews);
    $writer->givePermissionTo([$editArticles, $editNews]);
    $admin->givePermissionTo($adminPermission);
}

if ($scenario === 'teams') {
    $editArticles = Permission::create(['name' => 'edit-articles']);
    $global = Role::create(['name' => 'admin']);
    $registrar->setPermissionsTeamId(7);
    $seven = Role::create(['name' => 'writer']);
    $registrar->setPermissionsTeamId(8);
    $eight = Role::create(['name' => 'writer']);
    $registrar->setPermissionsTeamId(null);

    $global->givePermissionTo($editArticles);
    $seven->givePermissionTo($editArticles);
    $eight->givePermissionTo($editArticles);
}

$registrar->forgetCachedPermissions();
$registrar->getPermissions();

echo serialize($app['cache']->store()->get($registrar->cacheKey));
