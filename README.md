# Gerador/Verificador de Assinaturas
Projeto 2 da disciplina de Segurança Computacional, com objetivo de implementar gerador/verificador de assinaturas. Implementação de RSA com OAEP de padding.

## Instruções de uso
Execute o arquivo run.py, com a flag -s indicando o arquivo a ser cifrado e -o o arquivo para salvar a mensagem cifrada.


```console
cd src
python3 run.py -s ../files/test.txt -o mensagem_cifrada.bin
```

Requer apenas Python 3, sem dependências. A geração das chaves pode levar alguns segundos.

O tamanho máximo da mensagem é de cerca de 213 bytes. Esse é um limite do próprio RSA-OAEP com chave de 2048 bits: na prática, arquivos maiores são cifrados com uma cifra simétrica, e o RSA protege só a chave.

Projeto didático: não use para proteger dados reais.

---

> **Sobre esta versão:** o projeto original foi feito sem IA. Em 24/12/2026, o repositório foi revitalizado com auxílio de IA (Claude). [Ver a versão original](https://github.com/ciriatico/SC-T2-UnB/tree/v1.0.0).
>
> O que a IA fez:
> - Descobriu por que mensagens longas não eram decifradas (limite do OAEP) e adicionou um erro claro para esse caso.
> - Garantiu chaves de tamanho correto e passou a gerar os primos com `secrets`.
