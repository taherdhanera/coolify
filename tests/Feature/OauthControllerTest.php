<?php

use App\Actions\Fortify\ResetUserPassword;
use App\Models\InstanceSettings;
use App\Models\OauthSetting;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;
use Laravel\Socialite\Facades\Socialite;

uses(RefreshDatabase::class);

beforeEach(function () {
    config()->set('app.maintenance.driver', 'file');

    InstanceSettings::create([
        'id' => 0,
        'is_registration_enabled' => false,
        'is_oauth_registration_enabled' => false,
    ]);

    OauthSetting::create([
        'provider' => 'google',
        'client_id' => 'client-id',
        'client_secret' => 'client-secret',
        'redirect_uri' => 'https://coolify.example.com/auth/google/callback',
        'tenant' => 'example.com',
    ]);
});

function mockGoogleOauthUser(?string $email, string $name = 'Example User'): void
{
    $provider = Mockery::mock();
    $provider->shouldReceive('setConfig')->once()->andReturnSelf();
    $provider->shouldReceive('with')->once()->with(['hd' => 'example.com'])->andReturnSelf();
    $provider->shouldReceive('user')->once()->andReturn((object) [
        'email' => $email,
        'name' => $name,
        'id' => 'google-user-id',
    ]);

    Socialite::shouldReceive('driver')->once()->with('google')->andReturn($provider);
}

it('logs in an existing user when the oauth provider returns a mixed-case email', function () {
    $user = User::factory()->create([
        'email' => 'username@example.edu',
    ]);

    mockGoogleOauthUser('UserName@example.edu');

    $response = $this->get(route('auth.callback', 'google'));

    $response->assertRedirect('/');
    $this->assertAuthenticatedAs($user);
    expect(User::count())->toBe(1);
});

it('allows oauth self-registration when general registration is disabled and oauth registration is enabled', function () {
    InstanceSettings::findOrFail(0)->update([
        'is_registration_enabled' => false,
        'is_oauth_registration_enabled' => true,
    ]);

    mockGoogleOauthUser('NewUser@example.edu');

    $response = $this->get(route('auth.callback', 'google'));

    $response->assertRedirect('/');
    $user = User::whereEmail('newuser@example.edu')->first();

    expect($user)->not->toBeNull();
    expect($user->oauth_provider)->toBe('google');
    expect($user->password)->toBeNull();
    $this->assertAuthenticatedAs($user);
});

it('keeps oauth self-registration blocked when both registration options are disabled', function () {
    mockGoogleOauthUser('blocked@example.edu');

    $response = $this->from('/login')->get(route('auth.callback', 'google'));

    $response->assertRedirect('/login');
    $this->assertGuest();
    expect(User::whereEmail('blocked@example.edu')->exists())->toBeFalse();
});

it('keeps existing general registration behavior for oauth self-registration', function () {
    InstanceSettings::findOrFail(0)->update([
        'is_registration_enabled' => true,
        'is_oauth_registration_enabled' => false,
    ]);

    mockGoogleOauthUser('general@example.edu');

    $response = $this->get(route('auth.callback', 'google'));

    $response->assertRedirect('/');
    expect(User::whereEmail('general@example.edu')->exists())->toBeTrue();
});

it('rejects oauth logins when the provider does not return an email address', function (?string $providerEmail) {
    InstanceSettings::findOrFail(0)->update([
        'is_registration_enabled' => true,
    ]);

    mockGoogleOauthUser($providerEmail);

    $response = $this->from('/login')->get(route('auth.callback', 'google'));

    $response->assertRedirect('/login');
    expect(User::count())->toBe(0);
})->with([
    'null email' => [null],
    'blank email' => ['   '],
]);

it('does not let oauth-only users create a password through reset', function () {
    $user = User::factory()->create([
        'password' => null,
        'oauth_provider' => 'google',
    ]);

    expect(fn () => (new ResetUserPassword)->reset($user, [
        'password' => 'password',
        'password_confirmation' => 'password',
    ]))->toThrow(ValidationException::class);

    expect($user->refresh()->password)->toBeNull();
});

it('does not authenticate oauth-only users with a password', function () {
    User::factory()->create([
        'email' => 'oauth@example.edu',
        'password' => Hash::make('password'),
        'oauth_provider' => 'google',
    ]);

    $response = $this->from('/login')->post('/login', [
        'email' => 'oauth@example.edu',
        'password' => 'password',
    ]);

    $response->assertRedirect('/login');
    $this->assertGuest();
});
