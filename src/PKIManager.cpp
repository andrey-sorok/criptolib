#include "PKIManager.h"

#include <fstream>

void X509StoreDeleter::operator()(X509_STORE *p) const
{
    X509_STORE_free(p);
}

void X509Deleter::operator()(X509 *p) const
{
    X509_free(p);
}

void EVPPKEYDeleter::operator()(EVP_PKEY *p) const
{
     EVP_PKEY_free(p); 
}


bool PKIManager::load_ca(const std::string& ca_path)
{
    X509_STORE *raw_store = X509_STORE_new();
    if(!raw_store)
        return false;

    ca_store.reset(raw_store);
    if(X509_STORE_load_file(ca_store.get(), ca_path.c_str()) != 1)
    {
        //std::cerr << "Failed to load CA file: " << ca_path << std::endl;
        ERR_print_errors_fp(stderr); // <--- ЭТО покажет причину
        return false;
    }

    return true;
}

bool PKIManager::load_crl(const std::string& crl_path)
{
    if (!ca_store)
        return false;

    FILE* f_crl = fopen(crl_path.c_str(), "r");
    if (!f_crl)
        return false;

    X509_CRL* raw_crl = PEM_read_X509_CRL(f_crl, nullptr, nullptr, nullptr);
    fclose(f_crl);
    if (!raw_crl)
        return false;

    // X509_STORE_add_crl забирает свою ссылку на CRL, нашу нужно освободить
    if (X509_STORE_add_crl(ca_store.get(), raw_crl) != 1)
    {
        X509_CRL_free(raw_crl);
        return false;
    }
    X509_CRL_free(raw_crl);

    // Включаем проверку отзыва только тогда, когда CRL реально загружен.
    // CRL_CHECK       — проверять CRL конечного сертификата;
    // CRL_CHECK_ALL   — проверять CRL по всей цепочке.
    X509_STORE_set_flags(ca_store.get(),
                         X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);

    return true;
}

bool PKIManager::load_cert(const std::string& cert_path)
{

    FILE* f_cert = fopen(cert_path.c_str(), "r");
    if(!f_cert)        
        return false;

    X509 *raw_cert = nullptr;
  
    if(PEM_read_X509(f_cert, &raw_cert, nullptr, nullptr) == nullptr)
    {
        if(f_cert)
            fclose(f_cert);
        return false;
    }

    cert.reset(raw_cert);

    fclose(f_cert);
    return true;
}

bool PKIManager::load_key(const std::string& key_path)
{
    FILE* f_key = fopen(key_path.c_str(), "r");
    if(!f_key)
        return false;

    EVP_PKEY * raw_key = nullptr;
    if(!PEM_read_PrivateKey(f_key, &raw_key, nullptr, nullptr))
    {
        if(f_key)
            fclose(f_key);

        return false;
    }

    key.reset(raw_key);

    fclose(f_key);
    return true;
}


bool PKIManager::validate_pair() const
{
    if(!cert || !key)
        return false;

    if(X509_check_private_key(cert.get(), key.get()) != 1)
        return false;
        
    return true;    
}