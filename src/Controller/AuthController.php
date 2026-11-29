<?php

declare(strict_types=1);

namespace App\Controller;

use App\Form\LoginFormType;
use App\Service\SecurityDatabaseService;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Authentication\AuthenticationUtils;

class AuthController extends AbstractController
{
    #[Route('/login', name: 'app_login')]
    public function login(AuthenticationUtils $authenticationUtils, SecurityDatabaseService $db): Response
    {
        if ($this->getUser()) {
            return $this->redirectToRoute('app_dashboard');
        }

        // Ensure DB and initial Admin user from .env exist
        $db->getPdo();

        $error = $authenticationUtils->getLastAuthenticationError();
        $lastUsername = $authenticationUtils->getLastUsername() ?: ($_ENV['APP_ADMIN_USERNAME'] ?? 'admin');

        $form = $this->createForm(LoginFormType::class, [
            'username' => $lastUsername,
        ]);

        return $this->render('security/login.html.twig', [
            'loginForm' => $form->createView(),
            'error' => $error,
            'env_admin_user' => $_ENV['APP_ADMIN_USERNAME'] ?? 'admin',
            'db_driver' => $db->getDbDriverName(),
            'pgadmin_email' => $_ENV['PGADMIN_DEFAULT_EMAIL'] ?? 'pgadmin@security-center.local',
            'pgadmin_port' => $_ENV['PGADMIN_LISTEN_PORT'] ?? '5059',
        ]);
    }

    #[Route('/logout', name: 'app_logout')]
    public function logout(): void
    {
        throw new \LogicException('Intercepted by Symfony Security logout key.');
    }
}
