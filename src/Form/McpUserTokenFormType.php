<?php

declare(strict_types=1);

namespace App\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\ChoiceType;
use Symfony\Component\Form\Extension\Core\Type\EmailType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Validator\Constraints\NotBlank;

class McpUserTokenFormType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('username', TextType::class, [
                'label' => 'Nazwa użytkownika / Urządzenia mobilnego',
                'attr' => [
                    'placeholder' => 'np. telefon_admina, analityk_sec',
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
                'constraints' => [new NotBlank()],
            ])
            ->add('email', EmailType::class, [
                'label' => 'Adres E-mail',
                'required' => false,
                'data' => 'mobile@security-center.local',
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('password', PasswordType::class, [
                'label' => 'Hasło logowania użytkownika',
                'required' => false,
                'attr' => [
                    'placeholder' => 'Opcjonalne hasło dla nowego konta',
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('label', TextType::class, [
                'label' => 'Opis klucza _mcp (np. Sterowanie z telefonu)',
                'data' => 'Mobile AI Agent Control (/ _mcp)',
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('quota_tier', ChoiceType::class, [
                'label' => 'Kontyngent czasowy i limit tokenów (_mcp Quota)',
                'choices' => [
                    '♾️ NULL / Limitless (Bezterminowy & Nielimitowany dostęp Admin/Phone)' => 'limitless',
                    '📅 7 Dni (Wygasa po 168h • Limit 5,000 wywołań MCP)' => '7d',
                    '⏱️ 5 Godzin (Tymczasowy dostęp mobilny • Limit 500 wywołań MCP)' => '5h',
                ],
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('role', ChoiceType::class, [
                'label' => 'Uprawnienia konta',
                'choices' => [
                    '🛡️ ROLE_ADMIN (Pełny wgląd w pakiety Wireshark, payloads, blokowanie i MCP)' => 'ROLE_ADMIN',
                    '👤 ROLE_USER (Podgląd statystyk i własnych urządzeń)' => 'ROLE_USER',
                ],
                'attr' => [
                    'class' => 'w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100',
                ],
            ])
            ->add('submit', SubmitType::class, [
                'label' => '🔑 Utwórz Usera & Wygeneruj Klucz _mcp',
                'attr' => [
                    'class' => 'rounded-lg bg-teal-500 hover:bg-teal-400 px-4 py-2 text-xs font-bold text-slate-950 shadow cursor-pointer transition',
                ],
            ]);
    }
}
