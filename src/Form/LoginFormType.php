<?php

declare(strict_types=1);

namespace App\Form;

use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\OptionsResolver\OptionsResolver;
use Symfony\Component\Validator\Constraints\NotBlank;

class LoginFormType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('username', TextType::class, [
                'label' => 'Username / Login Admina (z pliku .env)',
                'attr' => [
                    'placeholder' => 'admin',
                    'class' => 'w-full rounded-xl bg-slate-900/90 border border-slate-700 px-4 py-2.5 text-sm text-slate-100 focus:border-teal-400 focus:outline-none',
                ],
                'constraints' => [new NotBlank()],
            ])
            ->add('password', PasswordType::class, [
                'label' => 'Hasło (APP_ADMIN_PASSWORD)',
                'attr' => [
                    'placeholder' => '••••••••••••',
                    'class' => 'w-full rounded-xl bg-slate-900/90 border border-slate-700 px-4 py-2.5 text-sm text-slate-100 focus:border-teal-400 focus:outline-none',
                ],
                'constraints' => [new NotBlank()],
            ])
            ->add('submit', SubmitType::class, [
                'label' => 'Zaloguj do Security Center',
                'attr' => [
                    'class' => 'w-full rounded-xl bg-gradient-to-r from-teal-500 to-cyan-500 px-5 py-3 text-sm font-bold text-slate-950 shadow-lg shadow-teal-500/20 hover:brightness-110 transition cursor-pointer',
                ],
            ]);
    }

    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            'csrf_protection' => true,
            'csrf_field_name' => '_token',
            'csrf_token_id' => 'authenticate',
        ]);
    }
}
